//! Key lookup is not quadratic (ADR-011, D11): a table of m keys costs
//! O(log m) comparisons per lookup. These tests count the comparisons of a
//! `Key` that a parse makes, so no clock and no host load decides them; at
//! 2^18 flat keys the parser makes 67.4 per key (one descent of the index
//! to find a key, one to insert it), where a scan would make about 2^17.
//! Each shape runs on a ladder of sizes, smallest first: a full scan per
//! key fails at the first rung (2^10) in under a second. A quadratic with
//! a smaller share of the keys per step can pass the first rung and fail
//! a later one, still by the count: a scan of the members after every
//! index hit failed at 2^13 (34,175,635 comparisons against 6,881,280).
//!
//! Every parse on the ladders is checked three ways (`counted`):
//!
//! 1. The key comparisons of tables still being built (`Builder`, through
//!    `Key`), in the scan, the index and the `finish` loop, within the
//!    bounds above.
//! 2. The reads of a finished `Table`'s keys (`value::count`): every key
//!    comparison of `get`, `insert` and `collect`, and every key that
//!    `iter`, `keys` or the iterator of `&Table` hands out, so a
//!    comparison made through a handed-out key needs a counted read
//!    first. From `key::into_table` on, keys are `String`s, and the parser
//!    still holds finished tables (child tables while their parent
//!    finishes, inline tables, the root), but it has no reason to read
//!    their keys, so the bound is exactly 0. A `debug_assert!` over a
//!    finished table with `get`, one through `iter` and `==`, or a rebuild
//!    through `insert` fails at the first rung, in under a second (#228:
//!    about 525,000 reads at 2^10 keys).
//! 3. A cost that compares no key, such as an extra pass over an array of
//!    tables per `[[a]]` header (#217's M6), cannot be counted. A backstop
//!    bounds the parse's own CPU time instead, the first field of
//!    `/proc/thread-self/schedstat` read before and after it (as #178,
//!    ADR-051): `CPU_NS_PER_BYTE` = 6,000 ns per input byte, with no floor.
//!    Own CPU leaves out every run queue wait, so host load changes it
//!    1.5 to 3 times (SMT, frequency) where it changed the wall clock 20
//!    times. Without schedstat the backstop is skipped with a note, except
//!    under CI (`GITHUB_ACTIONS`), where that fails.
//!
//! The budget, from the debug test profile that CI and the validation
//! suite run: own CPU per input byte of each rung, lowest to highest over
//! #228's runs (3 unloaded; 10 with 24 spinners in one scope at
//! CPUQuota=300 %, 97-366 s of wall each), which agree with the planning
//! runs on #225's tree (at most 1.3 µs):
//!
//! | shape, top rung | unloaded | 24 spinners |
//! |---|---|---|
//! | 2^18 flat / dotted / inline keys (3.3-4.2 MB) | 0.45-1.04 µs | 0.84-1.29 µs |
//! | 2^16 `[[a]]` (0.79 MB) | 0.19-0.30 µs | 0.44-0.59 µs |
//! | 2^16 `[tN]` (0.97 MB) | 0.68-0.73 µs | 1.08-1.37 µs |
//! | 2^16 `[s.tN.u]` (1.55 MB) | 0.48-0.91 µs | 0.94-1.26 µs |
//! | 2^10 to 2^14 rungs (10-224 kB) | 0.28-1.13 µs | 0.33-1.40 µs |
//! | M6 on 2^16 `[[a]]` | 30.5 and 33.8 µs | not run |
//!
//! 6 µs is about the geometric mean of the worst legitimate cost under
//! load and M6's lower figure (sqrt(1.3 x 30.5) = 6.3 in planning,
//! sqrt(1.4 x 30.5) = 6.5 here, rounded down): 4.3 times above the one
//! and 5.1 times below the other. At 4 µs the margin to load would shrink
//! to under 3 times, the spread between identical runs; at 12 µs a pass of
//! half M6's cost would pass. The smallest rungs get 61-122 ms for 3-27 ms
//! of use, so they need no floor. The bound is read after the parse, so M6
//! fails after its 24-27 s of CPU, not early.
//!
//! Seen by none of the three: the derived `==` and `Clone` and the
//! `Debug` of a table (position by position, linear by construction); a
//! comparison written on the members inside `value.rs` itself, which
//! bypasses its counted helpers; and a cost that compares no key below
//! 6 µs per byte (about a fifth of M6's). A `--release` build is held to
//! the same bound; measured once unloaded, its parse took at most
//! 0.25 µs per byte (2.5 to 10 times less than debug per rung) and M6
//! 13.2 µs, so M6 still fails there, with a margin of 2.2 times instead
//! of 5.

use crate::{Error, ErrorKind, Limits, MAX_DEPTH, Table, Value, parse};
use crate::{key, value};

/// The limits of the conformance harness: `max_bytes` far above the
/// largest input here (about 4 MiB).
fn limits() -> Limits {
    Limits::new(1 << 24, MAX_DEPTH).expect("valid limits")
}

/// The most comparisons a parse of `segments` key segments into tables of
/// at most `keys` members may make. Each segment is one descent through
/// its table's index and each new member one more; std's `BTreeMap`
/// (B = 6) compares at most 11 keys per node over about
/// 0.39 log2(m) + 1 levels, about 8.6 log2(m) + 22 per new key at worst,
/// which `12 * (log2(keys) + 1)` covers. The measured parser makes at
/// most 0.30 of it; a full scan per key exceeds it 3.9 times at 2^10
/// keys, 45 times at 2^14 and 575 times at 2^18.
fn upper(keys: usize, segments: usize) -> usize {
    12 * segments * (keys.ilog2() as usize + 1)
}

/// Own CPU time a parse may take per input byte, in ns: the backstop for
/// a cost that compares no key (see the module doc for its derivation).
/// Derived on the debug test profile, which CI and the validation suite
/// run; a `--release` parse is 2.5 to 10 times cheaper and M6 about 2.6
/// times, so the bound is looser there (module doc).
const CPU_NS_PER_BYTE: u64 = 6_000;

/// The own CPU a parse of `bytes` input bytes may take, in ns.
fn cpu_budget(bytes: usize) -> u64 {
    CPU_NS_PER_BYTE.saturating_mul(u64::try_from(bytes).unwrap_or(u64::MAX))
}

/// The CPU time this thread has run so far, in ns, from the first field
/// of `/proc/thread-self/schedstat`; `None` where the kernel does not
/// say. It is the thread's own time on a CPU, so a run queue wait under
/// host load never counts, unlike a clock (#178, ADR-051).
fn cpu_ns() -> Option<u64> {
    parse_cpu_ns(&std::fs::read_to_string("/proc/thread-self/schedstat").ok()?)
}

/// The first field of a schedstat line: decimal digits only, within `u64`.
fn parse_cpu_ns(text: &str) -> Option<u64> {
    let field = text.split_ascii_whitespace().next()?;
    if !field.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    field.parse().ok()
}

/// The backstop's verdict on a parse.
#[derive(Debug, PartialEq, Eq)]
enum Cpu {
    /// The parse took `used` ns of own CPU, at most `budget`.
    Within { used: u64, budget: u64 },
    /// The parse took `used` ns of own CPU, more than `budget`.
    Over { used: u64, budget: u64 },
    /// No reading, outside CI: the backstop did not run, and says so.
    Skipped,
    /// No reading under CI (`GITHUB_ACTIONS` set): a failure, so that a
    /// green CI never skipped the backstop.
    Unread,
}

/// Judges the readings `before` and `after` a parse of `bytes` input
/// bytes. A second reading below the first counts as no CPU.
fn cpu_verdict(before: Option<u64>, after: Option<u64>, bytes: usize, ci: bool) -> Cpu {
    let budget = cpu_budget(bytes);
    match (before, after) {
        (Some(before), Some(after)) => {
            let used = after.saturating_sub(before);
            if used <= budget {
                Cpu::Within { used, budget }
            } else {
                Cpu::Over { used, budget }
            }
        }
        _ if ci => Cpu::Unread,
        _ => Cpu::Skipped,
    }
}

/// Parses `input` and checks, in this order: the `Key` comparisons it made,
/// at least one for every key but the first, which leaves a counter that
/// never ran no way to pass, and at most `upper(keys, segments)`; that it
/// read no key of a finished `Table` (`value::count`); and that its own
/// CPU time stayed within `cpu_budget` of the input's length.
fn counted(what: &str, keys: usize, segments: usize, input: &str) -> Result<Table, Error> {
    key::count::take();
    value::count::take();
    let before = cpu_ns();
    let parsed = parse(input.as_bytes(), &limits());
    let after = cpu_ns();
    let comparisons = key::count::take();
    let finished = value::count::take();
    let (low, high) = (keys - 1, upper(keys, segments));
    assert!(
        (low..=high).contains(&comparisons),
        "{what}: {comparisons} key comparisons, expected {low}..={high}"
    );
    assert_eq!(
        finished, 0,
        "{what}: {finished} reads of a finished Table's keys; the parser makes none \
         (value::count in value.rs counts them)"
    );
    let ci = std::env::var_os("GITHUB_ACTIONS").is_some();
    let cpu = match cpu_verdict(before, after, input.len(), ci) {
        Cpu::Within { used, budget } => format!(
            "{used} ns own CPU ({} ns per byte of {}), at most {budget}",
            used / u64::try_from(input.len().max(1)).unwrap_or(u64::MAX),
            input.len()
        ),
        Cpu::Over { used, budget } => panic!(
            "{what}: {used} ns own CPU for {} bytes, more than {budget} ({CPU_NS_PER_BYTE} ns per byte)",
            input.len()
        ),
        Cpu::Skipped => String::from("own CPU not checked: /proc/thread-self/schedstat unread"),
        Cpu::Unread => panic!(
            "{what}: /proc/thread-self/schedstat unread under CI, so the CPU backstop cannot run"
        ),
    };
    eprintln!("{what}: {comparisons} key comparisons, at most {high}; {cpu}");
    parsed
}

fn table_len(t: &Table, key: &str) -> Option<usize> {
    t.get(key).and_then(Value::as_table).map(Table::len)
}

fn lookup<'t>(t: &'t Table, path: &[&str]) -> Option<&'t Value> {
    let (first, rest) = path.split_first()?;
    let mut v = t.get(first)?;
    for key in rest {
        v = v.as_table()?.get(key)?;
    }
    Some(v)
}

#[test]
fn many_keys_not_quadratic() {
    for n in [1 << 10, 1 << 14, 1 << 18] {
        let last = format!("k{}", n - 1);
        let input: String = (0..n).map(|i| format!("k{i} = {i}\n")).collect();
        let t = counted(&format!("{n} keys"), n, n, &input).expect("flat keys");
        assert_eq!(t.len(), n);
        let top = i64::try_from(n - 1).expect("small");
        assert_eq!(t.get(&last), Some(&Value::Integer(top)));

        let input: String = (0..n).map(|i| format!("a.k{i} = 0\n")).collect();
        let t = counted(&format!("{n} dotted keys"), n, 2 * n, &input).expect("dotted keys");
        assert_eq!(table_len(&t, "a"), Some(n));

        let mut input = String::from("a = {");
        for i in 0..n {
            if i > 0 {
                input.push_str(", ");
            }
            input.push_str(&format!("k{i} = 0"));
        }
        input.push('}');
        let t = counted(&format!("{n} inline keys"), n, n + 1, &input).expect("inline keys");
        assert_eq!(table_len(&t, "a"), Some(n));

        // The duplicate is found after the whole table was read.
        input.truncate(input.len() - 1);
        input.push_str(", k0 = 1}");
        let e = counted(
            &format!("{n} inline keys and a duplicate"),
            n,
            n + 2,
            &input,
        )
        .expect_err("duplicate key");
        assert_eq!(e.kind(), ErrorKind::DuplicateKey);
    }
}

#[test]
fn many_tables_not_quadratic() {
    for n in [1 << 10, 1 << 13, 1 << 16] {
        let input = "[[a]]\nx = 1\n".repeat(n);
        let t = counted(&format!("{n} [[a]]"), n, 2 * n, &input).expect("arrays of tables");
        assert_eq!(
            t.get("a").and_then(Value::as_array).map(<[Value]>::len),
            Some(n)
        );

        let input: String = (0..n).map(|i| format!("[t{i}]\nx = 1\n")).collect();
        let t = counted(&format!("{n} [tN]"), n, 2 * n, &input).expect("tables");
        assert_eq!(t.len(), n);

        let input: String = (0..n).map(|i| format!("[s.t{i}]\n[s.t{i}.u]\n")).collect();
        let t = counted(&format!("{n} [s.tN.u]"), n, 5 * n, &input).expect("nested tables");
        let last = format!("t{}", n - 1);
        assert!(lookup(&t, &["s", &last, "u"]).is_some());
    }
}

/// A table switches from a scan to its index when the ninth member
/// arrives: around that point a repeat of the first or the last key is
/// still found, and every key reads back.
#[test]
fn index_handover_keeps_verdicts() {
    for m in [8, 9, 10] {
        let keys: Vec<String> = (0..m).map(|i| format!("k{i}")).collect();
        let flat: String = keys.iter().map(|k| format!("{k} = 1\n")).collect();
        let inline = format!(
            "a = {{{}",
            keys.iter()
                .map(|k| format!("{k} = 1"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        for (shape, input, close) in [("flat", &flat, ""), ("inline", &inline, "}")] {
            let t = parse(format!("{input}{close}").as_bytes(), &limits()).expect(shape);
            let t = if close.is_empty() {
                &t
            } else {
                t.get("a").and_then(Value::as_table).expect("inline table")
            };
            assert_eq!(t.len(), m, "{shape} {m}");
            for k in &keys {
                assert_eq!(t.get(k), Some(&Value::Integer(1)), "{shape} {m}: {k}");
            }
            for repeat in [&keys[0], &keys[m - 1]] {
                let input = if close.is_empty() {
                    format!("{input}{repeat} = 2\n")
                } else {
                    format!("{input}, {repeat} = 2}}")
                };
                let e = parse(input.as_bytes(), &limits()).expect_err("duplicate");
                assert_eq!(e.kind(), ErrorKind::DuplicateKey, "{shape} {m}: {repeat}");
            }
        }
    }
}

/// The first field of a schedstat line, only as plain decimal digits
/// that fit a `u64`; anything else is no reading.
#[test]
fn schedstat_text_is_parsed_strictly() {
    assert_eq!(parse_cpu_ns("5 2000000 7\n"), Some(5));
    assert_eq!(parse_cpu_ns("0 0 0\n"), Some(0));
    assert_eq!(parse_cpu_ns("5"), Some(5));
    assert_eq!(parse_cpu_ns("18446744073709551615 0 0"), Some(u64::MAX));
    for bad in [
        "",
        "\n",
        " ",
        "x 1 2",
        "-1 0 0",
        "+5 0 0",
        "5x 0 0",
        "18446744073709551616 0 0",
    ] {
        assert_eq!(parse_cpu_ns(bad), None, "{bad:?}");
    }
}

/// 6,000 ns of own CPU per input byte, with no floor and no overflow.
#[test]
fn cpu_budget_is_six_microseconds_per_byte() {
    assert_eq!(CPU_NS_PER_BYTE, 6_000);
    assert_eq!(cpu_budget(786_432), 4_718_592_000);
    assert_eq!(cpu_budget(11_000), 66_000_000);
    assert_eq!(cpu_budget(0), 0);
    assert_eq!(cpu_budget(usize::MAX), u64::MAX);
}

/// The verdict on two readings: at the budget passes, one ns over fails, a
/// second reading below the first counts as no CPU, and a missing reading
/// skips locally but fails under CI.
#[test]
fn cpu_backstop_verdicts() {
    let budget = cpu_budget(1_000);
    for ci in [false, true] {
        assert_eq!(
            cpu_verdict(Some(10), Some(10 + budget - 1), 1_000, ci),
            Cpu::Within {
                used: budget - 1,
                budget
            }
        );
        assert_eq!(
            cpu_verdict(Some(10), Some(10 + budget), 1_000, ci),
            Cpu::Within {
                used: budget,
                budget
            }
        );
        assert_eq!(
            cpu_verdict(Some(10), Some(10 + budget + 1), 1_000, ci),
            Cpu::Over {
                used: budget + 1,
                budget
            }
        );
        assert_eq!(
            cpu_verdict(Some(10), Some(3), 1_000, ci),
            Cpu::Within { used: 0, budget }
        );
        assert_eq!(
            cpu_verdict(Some(0), Some(1), 0, ci),
            Cpu::Over { used: 1, budget: 0 }
        );
    }
    for (before, after) in [(None, Some(5)), (Some(5), None), (None, None)] {
        assert_eq!(cpu_verdict(before, after, 1_000, false), Cpu::Skipped);
        assert_eq!(cpu_verdict(before, after, 1_000, true), Cpu::Unread);
    }
}

/// The parse of a document with a child table, an inline table in an
/// inline table, an array of tables and the root compares keys only as
/// `Key` and reads no key of a finished `Table`.
#[test]
fn parse_makes_no_table_comparisons() {
    let input = "a = 1\nb = {c = 1, d = {e = 2, f = 3}}\n[t]\nx = 1\ny = 2\n[t.u]\nz = 3\n\
                 [[arr]]\nw = 1\nv = 2\n[[arr]]\nw = 2\n";
    key::count::take();
    value::count::take();
    let parsed = parse(input.as_bytes(), &limits());
    let finished = value::count::take();
    let comparisons = key::count::take();
    assert_eq!(finished, 0);
    assert!(comparisons > 0);
    let t = parsed.expect("parses");
    assert_eq!(t.len(), 4);
    assert!(lookup(&t, &["b", "d", "f"]).is_some());
    assert!(lookup(&t, &["t", "u", "z"]).is_some());
}

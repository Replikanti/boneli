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
//!    compares own CPU instead, the first field of
//!    `/proc/thread-self/schedstat` read before and after a parse (as
//!    #178, ADR-051), and each shape with itself: its first rung is the
//!    reference, and on every larger rung the own CPU per input byte may
//!    grow at most `GROWTH_LIMIT` = 7 times over the reference's. A
//!    linear parse keeps the factor near 1 at every size; M6 raises it with
//!    the number of headers. Both sides run on one host, in one profile
//!    and on one thread, so the host's speed cancels out: GitHub's hosted
//!    runners parse 2 to 5 times faster than the unloaded dev host and
//!    give the same factors (table below). Own CPU leaves out every run
//!    queue wait. Without schedstat the backstop is skipped with a note,
//!    except under CI (`GITHUB_ACTIONS`), where that fails.
//!
//! The reference is the cheapest of `REFERENCE_GROUPS` = 5 groups of
//! parses of the first rung, each lasting at least `REFERENCE_GROUP_NS` =
//! 20 ms. One such parse takes 1 to 8 ms on GitHub's runners, whose
//! schedstat moves in steps of about 1 ms, so a single parse could read
//! as half or twice its cost, or as 0; a group of 20 ms reads within 5 %.
//! Taking the cheapest group leaves out moments of contention, which a
//! parse of a few ms catches far more often than the seconds of a top
//! rung.
//!
//! The limit, from the debug test profile that CI and the validation suite
//! run: the growth of own CPU per byte over the shape's reference on the
//! rungs above the first, lowest to highest, and the mutants' at the top
//! rung, where they fail:
//!
//! | runs | legitimate | M6, 2^16 `[[a]]` | M6b, 2^16 `[tN]` |
//! |---|---|---|---|
//! | dev host, unloaded | 0.64-1.43 | 95.7 | 29.9 |
//! | dev host, 24 spinners at CPUQuota=300 %, 10 runs | 0.80-1.77 | | |
//! | 3 GitHub-hosted jobs (AMD EPYC 7763 and 9V45) | 0.96-1.17 | 49.3 | 31.6 |
//!
//! 7 is about the geometric mean of the worst legitimate growth under
//! load and the lowest mutant growth (sqrt(1.77 x 29.9) = 7.3,
//! rounded down): 4.0 times above the one and 4.3 times below the other.
//! At the middle rung (2^13) M6 reached 6.6 to 7.9 and M6b 4.3 to 4.7, so
//! M6 can fail there already; at the top rung both fail after their 10
//! to 70 s of CPU.
//!
//! Seen by none of the three: the derived `==` and `Clone` and the
//! `Debug` of a table (position by position, linear by construction); a
//! comparison written on the members inside `value.rs` itself, which
//! bypasses its counted helpers; and a cost that compares no key and
//! grows the per-byte cost less than 7 times by the top rung, under a
//! quarter of M6b's growth. The factors were measured on the debug
//! profile only.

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

/// How many groups of parses of a shape's first rung its reference is the
/// cheapest of (module doc).
const REFERENCE_GROUPS: usize = 5;

/// The own CPU, in ns, a group of reference parses lasts at least:
/// schedstat moves in steps of about 1 ms on GitHub's hosted runners,
/// where one parse of a first rung takes 1 to 8 ms, so a group of 20 ms
/// reads within 5 % (module doc).
const REFERENCE_GROUP_NS: u64 = 20_000_000;

/// The most parses one reference group makes, a stop for a reading that
/// never moves.
const REFERENCE_GROUP_MAX_PARSES: usize = 10_000;

/// The most a larger rung's own CPU per input byte may exceed its shape's
/// reference per byte, as a factor (module doc for its derivation). Both
/// sides run on the same host, profile and thread, so the bound does not
/// depend on how fast the host is.
const GROWTH_LIMIT: u64 = 7;

/// The cost of a shape's first rung: own CPU per parse, in ns, of the
/// cheapest of `REFERENCE_GROUPS` groups of parses of its `bytes` input
/// bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reference {
    used: u64,
    bytes: usize,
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

/// The own CPU between two readings; a second reading below the first
/// counts as none. `None` when either is missing.
fn cpu_used(before: Option<u64>, after: Option<u64>) -> Option<u64> {
    Some(after?.saturating_sub(before?))
}

/// The own CPU per parse, in ns, of the cheapest of `groups`, each the
/// own CPU of a group and its number of parses; groups without a parse
/// count for nothing, and none at all is `None`.
fn cheapest(groups: &[(u64, usize)]) -> Option<u64> {
    groups
        .iter()
        .filter(|&&(_, parses)| parses > 0)
        .min_by(|&&(a, m), &&(b, n)| (u128::from(a) * n as u128).cmp(&(u128::from(b) * m as u128)))
        .map(|&(used, parses)| used / parses as u64)
}

/// A larger rung's own CPU per byte over its reference's, in thousandths:
/// `used / bytes` against `reference.used / reference.bytes`, a reference
/// of 0 ns taken as 1 so that nothing divides by zero.
fn growth_milli(reference: Reference, used: u64, bytes: usize) -> u128 {
    let (num, den) = growth_terms(reference, used, bytes);
    num.saturating_mul(1000) / den
}

/// `used * reference.bytes` and `reference.used * bytes`, each at least 1
/// in its divisor role, so that `num / den` is the growth factor and
/// `num <= limit * den` compares it exactly; saturating, never a panic.
fn growth_terms(reference: Reference, used: u64, bytes: usize) -> (u128, u128) {
    let num = u128::from(used).saturating_mul(reference.bytes as u128);
    let den = u128::from(reference.used.max(1)).saturating_mul(bytes.max(1) as u128);
    (num, den)
}

/// The backstop's verdict on a parse.
#[derive(Debug, PartialEq, Eq)]
enum Cpu {
    /// The rung's own CPU per byte grew `growth` thousandths over its
    /// reference's, at most `GROWTH_LIMIT` times.
    Within { used: u64, growth: u128 },
    /// It grew more than `GROWTH_LIMIT` times.
    Over { used: u64, growth: u128 },
    /// No reading, outside CI: the backstop did not run, and says so.
    Skipped,
    /// No reading under CI (`GITHUB_ACTIONS` set): a failure, so that a
    /// green CI never skipped the backstop.
    Unread,
}

/// Judges `used` ns of own CPU for a parse of `bytes` input bytes against
/// its shape's `reference`; `None` for either is a missing reading.
fn cpu_verdict(reference: Option<Reference>, used: Option<u64>, bytes: usize, ci: bool) -> Cpu {
    match (reference, used) {
        (Some(reference), Some(used)) => {
            let growth = growth_milli(reference, used, bytes);
            let (num, den) = growth_terms(reference, used, bytes);
            if num <= den.saturating_mul(u128::from(GROWTH_LIMIT)) {
                Cpu::Within { used, growth }
            } else {
                Cpu::Over { used, growth }
            }
        }
        _ if ci => Cpu::Unread,
        _ => Cpu::Skipped,
    }
}

/// Parses `input` and checks the `Key` comparisons it made, at least one
/// for every key but the first, which leaves a counter that never ran no
/// way to pass, and at most `upper(keys, segments)`, then that it read no
/// key of a finished `Table` (`value::count`). On a shape's first rung
/// (`reference` still `None`) it then measures the shape's reference,
/// the cheapest of `REFERENCE_GROUPS` groups of parses; on a larger one
/// it checks
/// that the own CPU per byte grew at most `GROWTH_LIMIT` times over it.
fn counted(
    what: &str,
    keys: usize,
    segments: usize,
    input: &str,
    reference: &mut Option<Reference>,
) -> Result<Table, Error> {
    key::count::take();
    value::count::take();
    let before = cpu_ns();
    let parsed = parse(input.as_bytes(), &limits());
    let used = cpu_used(before, cpu_ns());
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
    let bytes = input.len();
    let cpu = match *reference {
        None => {
            let mut groups = Vec::with_capacity(REFERENCE_GROUPS);
            for _ in 0..REFERENCE_GROUPS {
                let Some(start) = cpu_ns() else { break };
                let mut parses = 0;
                let mut used = 0;
                while used < REFERENCE_GROUP_NS && parses < REFERENCE_GROUP_MAX_PARSES {
                    drop(parse(input.as_bytes(), &limits()));
                    parses += 1;
                    let Some(now) = cpu_ns() else { break };
                    used = now.saturating_sub(start);
                }
                groups.push((used, parses));
            }
            key::count::take();
            value::count::take();
            let least = if groups.len() == REFERENCE_GROUPS {
                cheapest(&groups)
            } else {
                None
            };
            match least {
                Some(used) => {
                    *reference = Some(Reference { used, bytes });
                    format!("reference {used} ns own CPU for {bytes} bytes")
                }
                None if ci => panic!(
                    "{what}: /proc/thread-self/schedstat unread under CI, so the CPU backstop cannot run"
                ),
                None => String::from("own CPU not checked: /proc/thread-self/schedstat unread"),
            }
        }
        Some(_) => match cpu_verdict(*reference, used, bytes, ci) {
            Cpu::Within { used, growth } => format!(
                "{used} ns own CPU for {bytes} bytes, per byte {}.{:03} times the reference, at most {GROWTH_LIMIT}",
                growth / 1000,
                growth % 1000
            ),
            Cpu::Over { used, growth } => panic!(
                "{what}: {used} ns own CPU for {bytes} bytes, per byte {}.{:03} times its \
                 reference, more than {GROWTH_LIMIT}",
                growth / 1000,
                growth % 1000
            ),
            Cpu::Skipped => String::from("own CPU not checked: /proc/thread-self/schedstat unread"),
            Cpu::Unread => panic!(
                "{what}: /proc/thread-self/schedstat unread under CI, so the CPU backstop cannot run"
            ),
        },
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
    let mut refs = [None; 4];
    for n in [1 << 10, 1 << 14, 1 << 18] {
        let last = format!("k{}", n - 1);
        let input: String = (0..n).map(|i| format!("k{i} = {i}\n")).collect();
        let t = counted(&format!("{n} keys"), n, n, &input, &mut refs[0]).expect("flat keys");
        assert_eq!(t.len(), n);
        let top = i64::try_from(n - 1).expect("small");
        assert_eq!(t.get(&last), Some(&Value::Integer(top)));

        let input: String = (0..n).map(|i| format!("a.k{i} = 0\n")).collect();
        let t = counted(&format!("{n} dotted keys"), n, 2 * n, &input, &mut refs[1])
            .expect("dotted keys");
        assert_eq!(table_len(&t, "a"), Some(n));

        let mut input = String::from("a = {");
        for i in 0..n {
            if i > 0 {
                input.push_str(", ");
            }
            input.push_str(&format!("k{i} = 0"));
        }
        input.push('}');
        let t = counted(&format!("{n} inline keys"), n, n + 1, &input, &mut refs[2])
            .expect("inline keys");
        assert_eq!(table_len(&t, "a"), Some(n));

        // The duplicate is found after the whole table was read.
        input.truncate(input.len() - 1);
        input.push_str(", k0 = 1}");
        let e = counted(
            &format!("{n} inline keys and a duplicate"),
            n,
            n + 2,
            &input,
            &mut refs[3],
        )
        .expect_err("duplicate key");
        assert_eq!(e.kind(), ErrorKind::DuplicateKey);
    }
}

#[test]
fn many_tables_not_quadratic() {
    let mut refs = [None; 3];
    for n in [1 << 10, 1 << 13, 1 << 16] {
        let input = "[[a]]\nx = 1\n".repeat(n);
        let t = counted(&format!("{n} [[a]]"), n, 2 * n, &input, &mut refs[0])
            .expect("arrays of tables");
        assert_eq!(
            t.get("a").and_then(Value::as_array).map(<[Value]>::len),
            Some(n)
        );

        let input: String = (0..n).map(|i| format!("[t{i}]\nx = 1\n")).collect();
        let t = counted(&format!("{n} [tN]"), n, 2 * n, &input, &mut refs[1]).expect("tables");
        assert_eq!(t.len(), n);

        let input: String = (0..n).map(|i| format!("[s.t{i}]\n[s.t{i}.u]\n")).collect();
        let t = counted(&format!("{n} [s.tN.u]"), n, 5 * n, &input, &mut refs[2])
            .expect("nested tables");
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

/// The growth factor is per byte on both sides, never divides by zero and
/// never overflows.
#[test]
fn growth_is_per_byte_on_both_sides() {
    let reference = Reference {
        used: 1_000_000,
        bytes: 10_000,
    };
    assert_eq!(growth_milli(reference, 2_000_000, 20_000), 1_000);
    assert_eq!(growth_milli(reference, 4_000_000, 20_000), 2_000);
    assert_eq!(growth_milli(reference, 500_000, 20_000), 250);
    let zero = Reference { used: 0, bytes: 10 };
    assert_eq!(growth_milli(zero, 5, 10), 5_000);
    assert_eq!(growth_milli(reference, 5, 0), 50);
    let huge = Reference {
        used: 1,
        bytes: usize::MAX,
    };
    assert_eq!(growth_milli(huge, u64::MAX, 1), u128::MAX);
    assert_eq!(REFERENCE_GROUPS, 5);
    assert_eq!(REFERENCE_GROUP_NS, 20_000_000);
    assert_eq!(GROWTH_LIMIT, 7);
}

/// The reference is the group with the least own CPU per parse, compared
/// exactly, not the group with the least CPU; a group without a parse
/// counts for nothing.
#[test]
fn reference_takes_the_cheapest_group() {
    assert_eq!(cheapest(&[]), None);
    assert_eq!(cheapest(&[(0, 0)]), None);
    assert_eq!(cheapest(&[(21_000_000, 7)]), Some(3_000_000));
    // 20 ms over 10 parses is cheaper than 21 ms over 7 or 2 ms over 1.
    assert_eq!(
        cheapest(&[(21_000_000, 7), (20_000_000, 10), (2_000_000, 1), (5, 0)]),
        Some(2_000_000)
    );
    assert_eq!(
        cheapest(&[(21_000_000, 7), (20_000_000, 10)]),
        Some(2_000_000)
    );
    // 2,000,001 ns per parse against 2,000,000.1: the second is cheaper.
    assert_eq!(
        cheapest(&[(2_000_001, 1), (20_000_001, 10)]),
        Some(2_000_000)
    );
    assert_eq!(cheapest(&[(u64::MAX, usize::MAX), (1, 1)]), Some(1));
}

/// The verdict on a larger rung: exactly at the limit passes, the least
/// excess fails even where the printed factor rounds down to the limit, a
/// second reading below the first counts as no CPU, and a missing reading
/// skips locally but fails under CI.
#[test]
fn cpu_backstop_verdicts() {
    let reference = Reference {
        used: 1_000,
        bytes: 1_000,
    };
    let limit = GROWTH_LIMIT;
    for ci in [false, true] {
        let v = |used: u64, bytes: usize| cpu_verdict(Some(reference), Some(used), bytes, ci);
        assert_eq!(
            v(limit * 1_000 - 1, 1_000),
            Cpu::Within {
                used: limit * 1_000 - 1,
                growth: u128::from(limit) * 1_000 - 1
            }
        );
        assert_eq!(
            v(limit * 1_000, 1_000),
            Cpu::Within {
                used: limit * 1_000,
                growth: u128::from(limit) * 1_000
            }
        );
        assert_eq!(
            v(limit * 1_000 + 1, 1_000),
            Cpu::Over {
                used: limit * 1_000 + 1,
                growth: u128::from(limit) * 1_000 + 1
            }
        );
        // 7.000333 times prints as 7.000 and still fails.
        assert_eq!(
            v(limit * 3_000 + 1, 3_000),
            Cpu::Over {
                used: limit * 3_000 + 1,
                growth: u128::from(limit) * 1_000
            }
        );
        assert_eq!(
            cpu_verdict(Some(reference), cpu_used(Some(10), Some(3)), 1_000, ci),
            Cpu::Within { used: 0, growth: 0 }
        );
    }
    assert_eq!(cpu_used(Some(10), Some(25)), Some(15));
    for (before, after) in [(None, Some(5)), (Some(5), None), (None, None)] {
        let used = cpu_used(before, after);
        assert_eq!(used, None);
        assert_eq!(
            cpu_verdict(Some(reference), used, 1_000, false),
            Cpu::Skipped
        );
        assert_eq!(cpu_verdict(Some(reference), used, 1_000, true), Cpu::Unread);
    }
    assert_eq!(cpu_verdict(None, Some(5), 1_000, false), Cpu::Skipped);
    assert_eq!(cpu_verdict(None, Some(5), 1_000, true), Cpu::Unread);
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

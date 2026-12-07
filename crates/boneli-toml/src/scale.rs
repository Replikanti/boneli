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
//! What is counted: the key comparisons of tables still being built
//! (`Builder`, through `Key`), in the scan, the index and the `finish`
//! loop. Known limits, both left to a follow-up issue:
//!
//! - A comparison on a finished `Table` is not counted. From
//!   `key::into_table` on, keys are `String`s, and the parser still holds
//!   finished tables (child tables while their parent finishes, inline
//!   tables, the root), so a `get`, `insert`, `collect`, `==` or a
//!   `debug_assert!` over one of them passes these tests at the counts of
//!   the unchanged parser, however many keys it compares.
//! - A cost that compares no key is outside these tests. An extra pass
//!   over an array of tables per `[[a]]` header passes them, although the
//!   30 s wall-clock bound they replace failed it (#217: 5 of 5 runs, 179
//!   to 308 s for 2^16 headers).

use crate::key::count;
use crate::{Error, ErrorKind, Limits, MAX_DEPTH, Table, Value, parse};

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

/// Parses `input` and checks the key comparisons it made: at least one
/// for every key but the first, which leaves a counter that never ran no
/// way to pass, and at most `upper(keys, segments)`.
fn counted(what: &str, keys: usize, segments: usize, input: &str) -> Result<Table, Error> {
    count::take();
    let parsed = parse(input.as_bytes(), &limits());
    let comparisons = count::take();
    let (low, high) = (keys - 1, upper(keys, segments));
    assert!(
        (low..=high).contains(&comparisons),
        "{what}: {comparisons} key comparisons, expected {low}..={high}"
    );
    eprintln!("{what}: {comparisons} key comparisons, at most {high}");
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

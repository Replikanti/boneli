//! What the pod adapter reads back from a pod, other than the JUnit report
//! (ADR-058, D9): the discovered dependency directories, the snapshot's
//! size, the server's WAL bound and data directory, and the free bytes of
//! the data directory's file system.
//!
//! Every byte here comes from a command that ran in the pod, so it is
//! hostile input on the host: each reader takes the exact shape its command
//! prints and nothing else, bounds what it keeps, never panics, and its
//! error names the problem with the offending value escaped and cut.

use boneli_app::RelativePath;

use crate::config::MAX_SEAL_PATHS;
use crate::template::escape_for_detail;

/// The characters `find -name` reads as a pattern (`fnmatch(3)`); each is
/// escaped by a backslash so that `discover` matches one name exactly.
pub const FIND_METACHARACTERS: &str = "\\*?[]";

/// The `find -name` operand that matches exactly `name`.
pub fn find_pattern(name: &str) -> String {
    let mut out = String::with_capacity(name.len() * 2);
    for c in name.chars() {
        if FIND_METACHARACTERS.contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The directories `find . -name <discover> -prune -type d -print0` printed:
/// NUL-terminated entries, each `./` and a canonical relative path whose
/// last component is exactly `discover`. Exactly one leading `./` is taken
/// off each entry; nested directories of the same name are not printed,
/// because `-prune` stops beneath the first. An entry that is not UTF-8,
/// holds a line break, is not such a path, or ends in another name, an
/// output that does not end with NUL, and more than [`MAX_SEAL_PATHS`]
/// entries are refused. The result is sorted and has no duplicates.
pub fn discovered(output: &[u8], discover: &str) -> Result<Vec<RelativePath>, String> {
    if output.is_empty() {
        return Ok(Vec::new());
    }
    let Some(body) = output.strip_suffix(b"\0") else {
        return Err(String::from(
            "the discovery's output does not end with NUL: it was cut or is not find's",
        ));
    };
    let mut paths = Vec::new();
    for entry in body.split(|b| *b == 0) {
        if paths.len() == MAX_SEAL_PATHS {
            return Err(format!(
                "more than {MAX_SEAL_PATHS} directories named {:?} were found",
                escape_for_detail(discover)
            ));
        }
        let shown = || escape_for_detail(&String::from_utf8_lossy(entry));
        let Ok(text) = std::str::from_utf8(entry) else {
            return Err(format!("the discovered name {:?} is not UTF-8", shown()));
        };
        if text.contains(['\n', '\r']) {
            return Err(format!(
                "the discovered name {:?} holds a line break",
                shown()
            ));
        }
        let Some(rest) = text.strip_prefix("./") else {
            return Err(format!(
                "the discovered name {:?} does not start with ./",
                shown()
            ));
        };
        let Ok(path) = RelativePath::parse(rest) else {
            return Err(format!(
                "the discovered name {:?} is not a canonical relative path",
                shown()
            ));
        };
        if rest.rsplit('/').next() != Some(discover) {
            return Err(format!(
                "the discovered name {:?} is not named {:?}",
                shown(),
                escape_for_detail(discover)
            ));
        }
        paths.push(path);
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

/// Decimal digits only, at most 20 (the digits of `u64::MAX`), as a `u64`.
fn decimal(what: &str, text: &str) -> Result<u64, String> {
    let ok = !text.is_empty() && text.len() <= 20 && text.bytes().all(|b| b.is_ascii_digit());
    let parsed = if ok { text.parse::<u64>().ok() } else { None };
    parsed.ok_or_else(|| {
        format!(
            "{what} {:?} is not a decimal number of at most 20 digits that fits 64 bits",
            escape_for_detail(text)
        )
    })
}

/// One line: the bytes without their single trailing line feed, UTF-8.
fn one_line<'a>(what: &str, output: &'a [u8]) -> Result<&'a str, String> {
    let line = output.strip_suffix(b"\n").unwrap_or(output);
    let shown = || escape_for_detail(&String::from_utf8_lossy(output));
    let text =
        std::str::from_utf8(line).map_err(|_| format!("{what} {:?} is not UTF-8", shown()))?;
    if text.contains(['\n', '\r']) {
        return Err(format!("{what} {:?} is more than one line", shown()));
    }
    Ok(text)
}

/// The longest data directory taken: `PATH_MAX`, 4,096 bytes with its
/// NUL, so 4,095 bytes of path.
pub const MAX_DATA_DIRECTORY_BYTES: usize = 4_095;

/// The snapshot's size `S` and the server's `max_wal_size` `W` in bytes,
/// as `psql -At` prints `SELECT pg_database_size(..),
/// pg_size_bytes(current_setting('max_wal_size'))`: one line `S|W`. The
/// data directory is read on its own, before any code of the tree runs
/// ([`data_directory`], ADR-092 D6).
pub fn database_size(output: &[u8]) -> Result<(u64, u64), String> {
    let line = one_line("the size query's output", output)?;
    let Some((size, wal)) = line.split_once('|') else {
        return Err(format!(
            "the size query's output {:?} is not <size>|<max_wal_size>",
            escape_for_detail(line)
        ));
    };
    Ok((
        decimal("the snapshot's size", size)?,
        decimal("max_wal_size", wal)?,
    ))
}

/// The server's data directory, as `psql -At` prints `SELECT
/// current_setting('data_directory')`: one line, the whole line, which
/// must be absolute, at most [`MAX_DATA_DIRECTORY_BYTES`] long and free of
/// control characters (a path may hold `|`). The setting is readable by a
/// superuser only, so a locked pod reads it in the lock and any other pod
/// right after the health checks (ADR-092, D6).
pub fn data_directory(output: &[u8]) -> Result<String, String> {
    let directory = one_line("the data directory query's output", output)?;
    if !directory.starts_with('/')
        || directory.len() > MAX_DATA_DIRECTORY_BYTES
        || directory.chars().any(char::is_control)
    {
        return Err(format!(
            "the data directory {:?} is not an absolute path of at most \
             {MAX_DATA_DIRECTORY_BYTES} bytes without control characters",
            escape_for_detail(directory)
        ));
    }
    Ok(String::from(directory))
}

/// The free bytes `F` of a file system, as `stat -f -c '%a %S'` prints
/// them: one line, the blocks free to an unprivileged user and the block
/// size. A product past `u64` is refused, never wrapped.
pub fn free_bytes(output: &[u8]) -> Result<u64, String> {
    let line = one_line("the free-space output", output)?;
    let Some((blocks, size)) = line.split_once(' ') else {
        return Err(format!(
            "the free-space output {:?} is not <blocks> <block size>",
            escape_for_detail(line)
        ));
    };
    let blocks = decimal("the free blocks", blocks)?;
    let size = decimal("the block size", size)?;
    blocks
        .checked_mul(size)
        .ok_or_else(|| format!("{blocks} free blocks of {size} bytes overflow 64 bits"))
}

/// The sizing rule of ADR-048 at run time: the free bytes `free` of the
/// file system of the server's data directory must hold `copies` copies of
/// the snapshot of
/// `size` bytes and the WAL of `wal` bytes, `free >= copies × size + wal`
/// (inclusive). A need past `u64` is refused.
pub fn sizing(free: u64, size: u64, copies: u64, wal: u64) -> Result<(), String> {
    let need = copies
        .checked_mul(size)
        .and_then(|n| n.checked_add(wal))
        .ok_or_else(|| {
            format!("{copies} copies of {size} bytes and a WAL of {wal} bytes overflow 64 bits")
        })?;
    if free >= need {
        Ok(())
    } else {
        Err(format!(
            "its file system has {free} free bytes; {copies} live copies of the snapshot of \
             {size} bytes and max_wal_size {wal} need {need} (ADR-048)"
        ))
    }
}

/// The last `max` bytes of a command's output, for an error detail: each
/// byte that is not printable ASCII escaped, so a detail never carries a
/// control character the workload chose.
pub fn tail(bytes: &[u8], max: usize) -> String {
    let start = bytes.len().saturating_sub(max);
    let cut = bytes.get(start..).unwrap_or_default();
    let mut out = String::new();
    if start > 0 {
        out.push_str("...");
    }
    out.push_str(&cut.escape_ascii().to_string());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(text: &str) -> RelativePath {
        RelativePath::parse(text).expect("a path")
    }

    /// Exactly one leading `./` is taken off each NUL-separated entry, and
    /// the result is sorted.
    #[test]
    fn discovery_parses_nul_separated() {
        assert_eq!(
            discovered(b"./a/node_modules\0./node_modules\0", "node_modules"),
            Ok(vec![rel("a/node_modules"), rel("node_modules")])
        );
        assert_eq!(discovered(b"", "node_modules"), Ok(vec![]));
        // A second `./` is not taken off: the rest is not canonical.
        assert!(discovered(b"././node_modules\0", "node_modules").is_err());
        // Not terminated: a cut output.
        assert!(discovered(b"./node_modules", "node_modules").is_err());
        // An empty entry between two NULs.
        assert!(discovered(b"./node_modules\0\0", "node_modules").is_err());
        // The same directory twice is kept once.
        assert_eq!(
            discovered(b"./node_modules\0./node_modules\0", "node_modules"),
            Ok(vec![rel("node_modules")])
        );
    }

    /// A name that is not UTF-8, holds a line break, leaves the workspace
    /// or ends in another name is refused, and the detail escapes it.
    #[test]
    fn discovery_refuses_bad_names() {
        for (output, what) in [
            (&b"./a\xff/node_modules\0"[..], "not UTF-8"),
            (b"./a\n/node_modules\0", "line break"),
            (b"./a\r/node_modules\0", "line break"),
            (b"/node_modules\0", "does not start with ./"),
            (b"./../node_modules\0", "canonical"),
            (b"./a//node_modules\0", "canonical"),
            (b"./a\\b/node_modules\0", "canonical"),
            (b"./node_modules/x\0", "is not named"),
            (b"./xnode_modules\0", "is not named"),
            (b".\0", "does not start with ./"),
        ] {
            let got = discovered(output, "node_modules");
            assert!(
                got.as_ref().is_err_and(|e| e.contains(what)),
                "{:?}: {got:?}",
                output.escape_ascii().to_string()
            );
            let detail = got.expect_err("refused");
            assert!(!detail.contains(['\n', '\r']), "{detail}");
        }
    }

    /// 1,024 directories are taken, 1,025 refused.
    #[test]
    fn discovery_count_bounds() {
        let many = |n: usize| {
            let mut out = Vec::new();
            for k in 0..n {
                out.extend_from_slice(format!("./p{k}/node_modules\0").as_bytes());
            }
            out
        };
        assert_eq!(
            discovered(&many(MAX_SEAL_PATHS), "node_modules").map(|p| p.len()),
            Ok(MAX_SEAL_PATHS)
        );
        let got = discovered(&many(MAX_SEAL_PATHS + 1), "node_modules");
        assert!(got.is_err_and(|e| e.contains("more than 1024")));
    }

    #[test]
    fn find_pattern_escapes_every_metacharacter() {
        assert_eq!(find_pattern("node_modules"), "node_modules");
        assert_eq!(find_pattern("a*b?[c]\\d"), "a\\*b\\?\\[c\\]\\\\d");
        assert_eq!(find_pattern("é"), "é");
    }

    /// F = c × S + W is accepted and one byte less is refused; with S =
    /// 100,000,000, c = 2 and W = 134,217,728 the need is 334,217,728.
    #[test]
    fn sizing_check_is_inclusive() {
        let (s, c, w) = (100_000_000, 2, 134_217_728);
        assert_eq!(sizing(334_217_728, s, c, w), Ok(()));
        let got = sizing(334_217_727, s, c, w);
        assert!(got.is_err_and(|e| e.contains("need 334217728")));
        assert!(sizing(u64::MAX, u64::MAX, 2, 0).is_err_and(|e| e.contains("overflow")));
        assert!(sizing(u64::MAX, u64::MAX, 1, 1).is_err_and(|e| e.contains("overflow")));
    }

    /// A `stat -f` output whose product passes `u64`, or that does not
    /// parse, is refused; the size query likewise.
    #[test]
    fn sizing_refuses_bad_stat() {
        assert_eq!(free_bytes(b"1000 4096\n"), Ok(4_096_000));
        assert_eq!(free_bytes(b"0 4096"), Ok(0));
        let max = format!("{} 2\n", u64::MAX);
        assert!(free_bytes(max.as_bytes()).is_err_and(|e| e.contains("overflow")));
        for bad in [
            &b""[..],
            b"\n",
            b"1000\n",
            b"1000  4096\n",
            b" 1000 4096\n",
            b"1000 4096 \n",
            b"1000 4096\n\n",
            b"-1 4096\n",
            b"+1 4096\n",
            b"1e3 4096\n",
            b"1000 4096\r\n",
            b"123456789012345678901 1\n",
            b"18446744073709551616 1\n",
            b"1000\t4096\n",
            b"\xff 1\n",
        ] {
            assert!(
                free_bytes(bad).is_err(),
                "{:?}",
                bad.escape_ascii().to_string()
            );
        }
        assert_eq!(
            database_size(b"7532403|134217728\n"),
            Ok((7_532_403, 134_217_728))
        );
        for bad in [
            &b""[..],
            b"7532403\n",
            b"7532403|\n",
            b"|1\n",
            b"1|2|/d\n",
            b"1|2\nNOTICE\n",
            b"1|2\r\n",
            b"a|1\n",
            b"1|2\xff\n",
        ] {
            assert!(
                database_size(bad).is_err(),
                "{:?}",
                bad.escape_ascii().to_string()
            );
        }
    }

    /// The data directory the lock or the read prints (ADR-092, D6): one
    /// whole line, absolute, at most 4,095 bytes, no control character.
    #[test]
    fn data_directory_readback_is_strict() {
        assert_eq!(
            data_directory(b"/tmp/pgdata\n"),
            Ok(String::from("/tmp/pgdata"))
        );
        assert_eq!(data_directory(b"/a|b"), Ok(String::from("/a|b")));
        let longest = format!("/{}\n", "d".repeat(MAX_DATA_DIRECTORY_BYTES - 1));
        assert!(data_directory(longest.as_bytes()).is_ok());
        let longer = format!("/{}\n", "d".repeat(MAX_DATA_DIRECTORY_BYTES));
        assert!(data_directory(longer.as_bytes()).is_err());
        for bad in [
            &b""[..],
            b"\n",
            b"pgdata\n",
            b"~/pgdata\n",
            b"/a\n/b\n",
            b"/a\nNOTICE\n",
            b"/a\r\n",
            b"/d\tx\n",
            b"/d\x7f\n",
            b"/d\x1b[2J\n",
            b"/d\xff\n",
        ] {
            assert!(
                data_directory(bad).is_err(),
                "{:?}",
                bad.escape_ascii().to_string()
            );
        }
    }

    #[test]
    fn tail_keeps_the_end_escaped() {
        assert_eq!(tail(b"abc", 10), "abc");
        assert_eq!(tail(b"abcdef", 3), "...def");
        assert_eq!(tail(b"a\nb\x1b", 10), "a\\nb\\x1b");
        assert_eq!(tail(b"", 10), "");
    }
}

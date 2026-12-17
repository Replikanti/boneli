//! What this adapter reads in the proxy's connection log (ADR-006, D8):
//! the `start` record that says the session is open, and the `allowed` and
//! `refused` records the port's [`EgressRecord`] counts. The log itself is
//! never rewritten or filtered.

use std::collections::BTreeMap;

use boneli_app::EgressRecord;

/// The fields of `line` when it is a record of `kind`.
fn fields<'a>(line: &'a str, kind: &str) -> Option<&'a str> {
    line.strip_prefix(kind)?.strip_prefix(' ')
}

/// The value of `key` in a record's fields.
fn field<'a>(fields: &'a str, key: &str) -> Option<&'a str> {
    fields
        .split(' ')
        .find_map(|f| f.strip_prefix(key)?.strip_prefix('='))
}

/// Whether `line`, without its `\n`, is the `start` record of the one log
/// version this adapter knows.
pub(crate) fn is_start(line: &[u8]) -> bool {
    std::str::from_utf8(line)
        .ok()
        .and_then(|l| fields(l, "start"))
        .is_some_and(|f| field(f, "v") == Some("1"))
}

/// The record of a session that allowed `hosts`: the `allowed` records per
/// host, in that order, and each `refused` host once, in the order first
/// refused. A connection is an `allowed` record, a CONNECT the proxy let
/// through, whether or not the tunnel then opened: it is written before the
/// name is resolved (ADR-006, D8), so it is what the prepare tried, which
/// is what the builder adopts (ADR-072, D5). Only complete lines count: a
/// kill can cut the last one, and half a host is not a host.
pub(crate) fn record(log: Vec<u8>, hosts: &[String]) -> EgressRecord {
    let mut allowed: BTreeMap<String, u64> = BTreeMap::new();
    let mut refused: Vec<String> = Vec::new();
    for line in log.split_inclusive(|&b| b == b'\n') {
        let Some(line) = line
            .strip_suffix(b"\n")
            .and_then(|l| std::str::from_utf8(l).ok())
        else {
            continue;
        };
        let endpoint = |f: &str| Some(format!("{}:{}", field(f, "host")?, field(f, "port")?));
        if let Some(host) = fields(line, "allowed").and_then(endpoint) {
            let count = allowed.entry(host).or_default();
            *count = count.saturating_add(1);
        } else if let Some(host) = fields(line, "refused").and_then(endpoint)
            && !refused.contains(&host)
        {
            refused.push(host);
        }
    }
    EgressRecord {
        connections: hosts
            .iter()
            .map(|h| (h.clone(), allowed.get(h).copied().unwrap_or(0)))
            .collect(),
        refused,
        log,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_record_forms() {
        let good = b"start t=0 v=1 unix_ms=1 allow=a.example:443 nat64=-";
        assert!(is_start(good));
        for bad in [
            &b""[..],
            b"start",
            b"started t=0 v=1",
            b"start t=0 v=2 unix_ms=1",
            b"start t=0 unix_ms=1",
            b"allowed t=0 id=1 host=v=1 port=443",
            b"start t=0 v=1 \xff",
        ] {
            assert!(!is_start(bad), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    /// Counts per allowed host in `open`'s order, a host without a
    /// connection included; each refused host once; the log untouched. A
    /// cut last line and one that is no UTF-8 count for nothing.
    #[test]
    fn record_counts_whole_lines() {
        let log = b"start t=0 v=1 unix_ms=1 allow=a.example:443,b.example:443 nat64=-\n\
            allowed t=1 id=1 host=b.example port=443\n\
            open t=2 id=1 addr=192.0.2.1:443\n\
            refused t=3 id=2 host=z.example port=443\n\
            refused t=4 id=3 host=b.example port=80\n\
            refused t=5 id=4 host=z.example port=443\n\
            allowed t=6 id=5 host=b.example port=443\n\
            allowed t=7 id=6 host=\xff port=443\n\
            refused t=8 id=7 host=cut.exam"
            .to_vec();
        let hosts = [String::from("b.example:443"), String::from("a.example:443")];
        let got = record(log.clone(), &hosts);
        assert_eq!(got.log, log);
        assert_eq!(
            got.connections,
            [
                (String::from("b.example:443"), 2),
                (String::from("a.example:443"), 0)
            ]
        );
        assert_eq!(got.refused, ["z.example:443", "b.example:80"]);
    }
}

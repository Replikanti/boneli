//! The name files of a pod's containers (ADR-042, D7): generated, written
//! at the fill point and bound read-only over the image's.

use boneli_app::ContainerName;
use boneli_sys::Families;

/// `/etc/hosts`: for each loopback address of the pod's `lo`, `localhost`
/// and every container's name, because applications address the services
/// of a compose file by name. One name per line: musl's resolver reads
/// lines of at most 1,023 bytes, and a pod has no container cap. `None`
/// when `lo` has no `127.0.0.1`, which every pod's must.
pub(crate) fn hosts(names: &[ContainerName], families: Families) -> Option<String> {
    if !families.ipv4 {
        return None;
    }
    let mut out = String::new();
    let addresses = ["127.0.0.1"]
        .into_iter()
        .chain(families.ipv6.then_some("::1"));
    for address in addresses {
        for name in ["localhost"]
            .into_iter()
            .chain(names.iter().map(ContainerName::as_str))
        {
            out.push_str(address);
            out.push('\t');
            out.push_str(name);
            out.push('\n');
        }
    }
    Some(out)
}

/// `/etc/hostname`, the container's name, which is its UTS name too.
pub(crate) fn hostname(name: &ContainerName) -> String {
    format!("{}\n", name.as_str())
}

/// `/etc/resolv.conf`: no name server, because the pod has no DNS (the
/// egress proxy resolves `CONNECT` names itself, ADR-006). Without one,
/// glibc and musl ask 127.0.0.1; a single attempt of a second bounds a
/// lookup there that nothing answers.
pub(crate) const RESOLV_CONF: &str = "options attempts:1 timeout:1\n";

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> ContainerName {
        ContainerName::parse(text).expect("a valid name")
    }

    /// The names of each address in a hosts text, as a resolver reads it.
    fn parse(text: &str) -> Vec<(String, Vec<String>)> {
        let mut out: Vec<(String, Vec<String>)> = Vec::new();
        for line in text.lines() {
            let mut words = line.split_ascii_whitespace();
            let address = words.next().expect("an address").to_string();
            let names = words.map(str::to_string);
            match out.iter_mut().find(|(a, _)| *a == address) {
                Some((_, all)) => all.extend(names),
                None => out.push((address, names.collect())),
            }
        }
        out
    }

    #[test]
    fn hosts_file_round_trips() {
        let long = "a".repeat(ContainerName::MAX_LENGTH);
        let names: Vec<ContainerName> = ["app", "db", "x-1", &long].map(name).to_vec();
        let expected: Vec<String> = ["localhost", "app", "db", "x-1", &long]
            .map(String::from)
            .to_vec();
        let both = Families {
            ipv4: true,
            ipv6: true,
        };
        let text = hosts(&names, both).expect("a hosts file");
        assert_eq!(
            parse(&text),
            [
                ("127.0.0.1".to_string(), expected.clone()),
                ("::1".to_string(), expected.clone())
            ]
        );
        // musl reads lines of at most 1,023 bytes.
        assert!(text.lines().all(|l| l.len() < 1023));
        let v4 = Families {
            ipv4: true,
            ipv6: false,
        };
        let text = hosts(&names, v4).expect("a hosts file");
        assert_eq!(parse(&text), [("127.0.0.1".to_string(), expected)]);
    }

    #[test]
    fn hosts_needs_the_ipv4_loopback() {
        for ipv6 in [false, true] {
            let families = Families { ipv4: false, ipv6 };
            assert_eq!(hosts(&[name("app")], families), None);
        }
    }

    #[test]
    fn hostname_is_the_name() {
        assert_eq!(hostname(&name("app")), "app\n");
    }

    #[test]
    fn resolv_conf_has_no_name_server() {
        assert!(!RESOLV_CONF.contains("nameserver"));
        assert_eq!(RESOLV_CONF.lines().count(), 1);
    }
}

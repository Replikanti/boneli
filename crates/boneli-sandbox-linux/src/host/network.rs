//! What a pod reaches (M0, "a process inside cannot reach any address
//! outside loopback") and how it resolves names (ADR-042, D3 and D7).

use super::probe::{Findings, findings};
use super::*;
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};

const EPERM: i32 = 1;
const EACCES: i32 = 13;
const EAFNOSUPPORT: i32 = 97;
const ENETUNREACH: i32 = 101;
const ECONNREFUSED: i32 = 111;

/// The host's IPv4 addresses, 127/8 left out, from `/proc/net/fib_trie`.
pub(super) fn host_ipv4() -> Vec<Ipv4Addr> {
    let text = fs::read_to_string("/proc/net/fib_trie").expect("read fib_trie");
    parse_fib_trie(&text)
        .into_iter()
        .filter(|a| !a.is_loopback())
        .collect()
}

/// The local addresses of a fib_trie text: an address line, then `/32 host
/// LOCAL`.
fn parse_fib_trie(text: &str) -> Vec<Ipv4Addr> {
    let mut out: Vec<Ipv4Addr> = Vec::new();
    let mut last = None;
    for line in text.lines() {
        if let Some(address) = line.trim_start().strip_prefix("|-- ") {
            last = address.parse::<Ipv4Addr>().ok();
        } else if line.contains("/32 host LOCAL")
            && let Some(address) = last
            && !out.contains(&address)
        {
            out.push(address);
        }
    }
    out
}

/// The addresses of an `/proc/net/if_inet6` text.
fn parse_if_inet6(text: &str) -> Vec<Ipv6Addr> {
    text.lines()
        .filter_map(|l| u128::from_str_radix(l.split_whitespace().next()?, 16).ok())
        .map(Ipv6Addr::from)
        .collect()
}

/// The host's IPv6 addresses, without `::1` and without the link-local
/// ones, which name nothing without an interface.
pub(super) fn host_ipv6() -> Vec<Ipv6Addr> {
    parse_if_inet6(&fs::read_to_string("/proc/net/if_inet6").unwrap_or_default())
        .into_iter()
        .filter(|a| !a.is_loopback() && a.segments()[0] & 0xffc0 != 0xfe80)
        .collect()
}

/// Runs the `connect` probe over `targets` in container `app`.
fn connect(host: &Host, id: &SandboxId, targets: &[String]) -> Findings {
    let out = host.run(
        id,
        &probe_in("app", "connect", &[("TARGETS", &targets.join(","))]),
    );
    findings(&out)
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn pod_reaches_nothing_but_loopback() {
    let _runs = shared();
    let host = Host::new("network");
    let spec = SandboxSpec {
        brokers: vec![boneli_app::Broker {
            name: boneli_app::BrokerName::parse("sql").expect("a valid name"),
            socket: host.broker_socket(),
        }],
        ..two()
    };
    let id = host.pod(&spec);
    // The host's own loopback has a listener here, and the pod's has not.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("listen");
    let port = listener.local_addr().expect("its address").port();
    let v4 = host_ipv4();
    assert!(!v4.is_empty(), "the host has an IPv4 address to try");
    let mut tcp4: Vec<String> = v4.iter().map(|a| format!("tcp/{a}:80")).collect();
    tcp4.push(format!("tcp/{}:{port}", v4[0]));
    tcp4.push(String::from("tcp/192.0.2.1:80"));
    tcp4.push(String::from("udp/192.0.2.1:53"));
    let mut tcp6: Vec<String> = host_ipv6()
        .iter()
        .map(|a| format!("tcp/[{a}]:80"))
        .collect();
    tcp6.push(String::from("tcp/[2001:db8::1]:443"));
    let local = format!("tcp/127.0.0.1:{port}");
    let mut all = tcp4.clone();
    all.extend(tcp6.clone());
    all.push(local.clone());
    all.push(String::from("unix//run/boneli/sql.sock"));
    all.push(String::from("unix//run/boneli/none.sock"));
    let got = connect(&host, &id, &all);
    for target in &tcp4 {
        assert_eq!(got.errno(target), Some(ENETUNREACH), "{target}");
    }
    for target in &tcp6 {
        let errno = got.errno(target);
        assert!(
            errno == Some(ENETUNREACH) || errno == Some(EAFNOSUPPORT),
            "{target}: {errno:?}"
        );
    }
    assert_eq!(got.errno(&local), Some(ECONNREFUSED));
    // The positive control: a broker's socket is reached, and only that.
    assert_eq!(got.errno("unix//run/boneli/sql.sock"), None);
    assert_eq!(got.errno("unix//run/boneli/none.sock"), Some(2));
    // Only lo, in both containers.
    for container in ["app", "db"] {
        let dev = host.sh_in(&id, container, "cat /proc/net/dev");
        let names: Vec<&str> = dev
            .lines()
            .filter_map(|l| l.split_once(':').map(|(name, _)| name.trim()))
            .collect();
        assert_eq!(names, ["lo"], "{dev}");
        let trie = host.sh_in(&id, container, "cat /proc/net/fib_trie");
        let local = parse_fib_trie(&trie);
        assert!(local.contains(&Ipv4Addr::LOCALHOST), "{trie}");
        assert!(local.iter().all(Ipv4Addr::is_loopback), "{local:?}");
    }
    // A raw ICMP socket and a ping socket.
    for (kind, errno) in [(3, EPERM), (2, EACCES)] {
        let script = format!("exit(socket(my $s, 2, {kind}, 1) ? 99 : $!+0);");
        assert_eq!(
            host.run(&id, &perl(&script)).status,
            ExitStatus::Code(errno),
            "socket type {kind}"
        );
    }
}

#[test]
fn address_parsers() {
    let trie = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n\
                Local:\n     |-- 10.0.0.7\n        /32 host LOCAL\n     |-- 10.0.0.255\n\
                \x20       /32 link BROADCAST\n     |-- 127.0.0.1\n        /32 host LOCAL\n";
    assert_eq!(
        parse_fib_trie(trie),
        [Ipv4Addr::new(10, 0, 0, 7), Ipv4Addr::LOCALHOST]
    );
    let inet6 = "00000000000000000000000000000001 01 80 10 80       lo\n\
                 fe800000000000000000000000000001 02 40 20 80     eth0\n";
    assert_eq!(
        parse_if_inet6(inet6),
        [Ipv6Addr::LOCALHOST, "fe80::1".parse().expect("an address")]
    );
}

/// A perl service that answers every connection on 127.0.0.1:5432 with
/// `hello`.
fn listener() -> Command {
    Command {
        container: name("db"),
        ..perl(
            "socket(my $s, 2, 1, 6) or die; \
             bind($s, pack('S n C4 x8', 2, 5432, 127, 0, 0, 1)) or die; \
             listen($s, 8) or die; \
             while (accept(my $c, $s)) { syswrite($c, 'hello'); close $c; }",
        )
    }
}

/// Connects to 127.0.0.1:5432 once and prints what it answers; ends with the
/// errno where nothing does.
fn client() -> Command {
    perl(
        "socket(my $s, 2, 1, 6) or die; \
         connect($s, pack('S n C4 x8', 2, 5432, 127, 0, 0, 1)) or exit($!+0); \
         print readline($s);",
    )
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn containers_share_loopback() {
    let _runs = shared();
    let host = Host::new("loopback");
    let id = host.pod(&two());
    let other = host.pod(&two());
    host.adapter.start(&id, &listener()).expect("start");
    let mut got = host.run(&id, &client());
    until("the service listens", || {
        got = host.run(&id, &client());
        got.status == ExitStatus::Code(0)
    });
    assert_eq!(got.stdout, b"hello");
    // Pods share nothing.
    assert_eq!(
        host.run(&other, &client()).status,
        ExitStatus::Code(ECONNREFUSED)
    );
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn containers_have_their_own_roots() {
    let _runs = shared();
    let host = Host::new("roots");
    let id = host.pod(&two());
    for (container, image) in [("app", "1\n"), ("db", "2\n")] {
        assert_eq!(host.sh_in(&id, container, "cat /image"), image);
        let uts = host.sh_in(&id, container, "cat /proc/sys/kernel/hostname");
        assert_eq!(uts, format!("{container}\n"));
        assert_eq!(host.sh_in(&id, container, "cat /etc/hostname"), uts);
        host.sh_in(&id, container, &format!("echo {container} > /tmp/mine"));
    }
    // `/tmp` is the container's, and an exec in it finds the last one's.
    assert_eq!(host.sh_in(&id, "app", "cat /tmp/mine"), "app\n");
    assert_eq!(host.sh_in(&id, "db", "cat /tmp/mine"), "db\n");
    // Only the first has the workspace, and starts there.
    assert_eq!(host.sh_in(&id, "app", "pwd"), "/workspace\n");
    assert_eq!(host.sh_in(&id, "db", "pwd"), "/\n");
    host.sh_in(&id, "db", "! [ -e /workspace ]");
    // The root is read-only, in both.
    for container in ["app", "db"] {
        host.sh_in(
            &id,
            container,
            "! (: > /new) 2>/dev/null && ! mkdir /etc/new 2>/dev/null",
        );
    }
}

/// The user and the group inside are the spec's user: one id is mapped, and a
/// group 0 would own what the image keeps for root's.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn user_and_group_are_the_specs() {
    let _runs = shared();
    let host = Host::new("ids");
    for user in [0, 999, 4_294_967_294] {
        let id = host.pod(&SandboxSpec { user, ..two() });
        for container in ["app", "db"] {
            let status = host.sh_in(&id, container, "cat /proc/self/status");
            let ids = |key: &str| -> Vec<String> {
                status
                    .lines()
                    .find_map(|l| l.strip_prefix(key))
                    .unwrap_or_else(|| panic!("no {key} in {status}"))
                    .split_whitespace()
                    .map(String::from)
                    .collect()
            };
            let all = vec![user.to_string(); 4];
            assert_eq!(ids("Uid:"), all, "{container}");
            assert_eq!(ids("Gid:"), all, "{container}");
        }
        // What it makes is its own.
        assert_eq!(
            host.sh(&id, "touch f && stat -c '%u %g' f").trim(),
            format!("{user} {user}")
        );
        host.adapter.destroy(&id).expect("destroy");
    }
}

/// Every container's root is an overlay with the pod's own layer on top, also
/// for an image of one layer (ADR-047, known limits).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn roots_are_overlays_of_two_layers_at_least() {
    let _runs = shared();
    let host = Host::with_images("one-layer", |_, mut images| {
        images.insert(String::from("one"), vec![PathBuf::from("/usr")]);
        images
    });
    let id = host.pod(&SandboxSpec {
        containers: vec![container("app", "one"), container("db", "rootfs-2")],
        ..spec()
    });
    for container in ["app", "db"] {
        let root = host.sh_in(&id, container, "grep ' / / ' /proc/self/mountinfo");
        assert!(root.contains(" - overlay "), "{container}: {root}");
        // The image's own files and the pod's mount points are there.
        host.sh_in(
            &id,
            container,
            "[ -x /bin/sh ] && [ -d /proc/1 ] && [ -e /etc/hosts ]",
        );
    }
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn localhost_resolves_inside() {
    let _runs = shared();
    let host = Host::new("names");
    let id = host.pod(&two());
    for container in ["app", "db"] {
        for wanted in ["localhost", "app", "db"] {
            let out = host.sh_in(&id, container, &format!("getent hosts {wanted}"));
            let address = out.split_whitespace().next().unwrap_or_default();
            assert!(
                address == "127.0.0.1" || address == "::1",
                "{container}: {wanted} is {out:?}"
            );
        }
        // No DNS: one attempt of a second for each of two address families,
        // where the resolver's defaults (two attempts of 5 s) would take up
        // to 20 s. 10 s lies between the two on a loaded host too.
        let lookup = Limits {
            wall_ms: 10_000,
            ..limits()
        };
        let out = host
            .adapter
            .exec(&id, &sh_in(container, "getent hosts example.com"), &lookup)
            .expect("exec");
        assert_eq!(out.status, ExitStatus::Code(2), "{out:?}");
    }
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn hosts_lists_ipv6_only_when_loopback_has_it() {
    let _runs = shared();
    let host = Host::new("ipv6");
    let id = host.pod(&spec());
    let addresses = parse_if_inet6(&host.sh(&id, "cat /proc/net/if_inet6 2>/dev/null || :"));
    let listed = host
        .sh(&id, "cat /etc/hosts")
        .lines()
        .any(|l| l == "::1\tlocalhost");
    report(&format!("lo of a pod has the IPv6 addresses {addresses:?}"));
    assert_eq!(listed, addresses.contains(&Ipv6Addr::LOCALHOST));
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn name_files_are_read_only() {
    let _runs = shared();
    let host = Host::new("name-files");
    for user in [0, 1000] {
        let id = host.pod(&SandboxSpec { user, ..two() });
        for container in ["app", "db"] {
            for file in ["hosts", "hostname", "resolv.conf"] {
                let file = format!("/etc/{file}");
                let before = host.sh_in(&id, container, &format!("cat {file}"));
                // Every way to change it fails; the files are the user's own
                // and 0644, so only the mount keeps it from a write.
                host.sh_in(
                    &id,
                    container,
                    &format!(
                        "echo x > /tmp/new; [ -O {file} ] && \
                         ! (echo x > {file}) 2>/dev/null && \
                         ! chmod 777 {file} 2>/dev/null && \
                         ! touch {file} 2>/dev/null && \
                         ! mv -f /tmp/new {file} 2>/dev/null && \
                         ! rm -f {file} 2>/dev/null && \
                         ! mount --bind /tmp/new {file} 2>/dev/null"
                    ),
                );
                assert_eq!(host.sh_in(&id, container, &format!("cat {file}")), before);
            }
        }
        host.adapter.destroy(&id).expect("destroy");
    }
}

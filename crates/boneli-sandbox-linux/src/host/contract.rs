//! The `Sandbox` contract suite on this adapter (ADR-042, D2 and D10).

use super::*;
use boneli_app::contract::Violation;
use boneli_app::contract::sandbox::{RefusedService, Workspace as Fixture, run};
use boneli_app::{Broker, BrokerName, Refusal, SkippedKind, SkippedNode};

/// The kinds of the fixture's socket calls, by the family perl's `socket`
/// takes: none is in the policy's list, so each is refused as a kind of its
/// own, and none is in ascending order of its name.
const VSOCK: u32 = 40;
const ALG: u32 = 38;
const KEY: u32 = 15;

/// What perl is refused for a socket of `family`, `count` times: it opens
/// every socket close-on-exec.
fn socket_refusal(family: &str, count: u64) -> Refusal {
    Refusal {
        row: String::from("SocketFamily"),
        syscall: String::from("socket"),
        arguments: format!("domain={family}, type=SOCK_STREAM|SOCK_CLOEXEC, protocol=0"),
        errno: String::from("EAFNOSUPPORT"),
        count,
        pid: Some(1),
        comm: Some(String::from("perl")),
    }
}

/// What `unshare -U` is refused, as the command `pid` of its exec.
fn unshare_refusal(pid: u32) -> Refusal {
    Refusal {
        row: String::from("NewUserNamespace"),
        syscall: String::from("unshare"),
        arguments: String::from("flags=CLONE_NEWUSER"),
        errno: String::from("EPERM"),
        count: 1,
        pid: Some(pid),
        comm: Some(String::from("unshare")),
    }
}

/// A perl statement that makes `count` refused socket calls.
fn sockets(family: u32, count: u32) -> String {
    format!("socket(my $s{family}, {family}, 1, 0) for 1..{count};")
}

/// A perl statement that waits for a file.
fn await_file(file: &str) -> String {
    format!("select(undef, undef, undef, 0.02) until -e \"{file}\";")
}

/// A shell command that waits for a file.
fn settled(file: &str) -> Command {
    sh(&format!("until [ -e {file} ]; do sleep 0.02; done"))
}

/// The suite's fixture on a fresh adapter. Real programs stand for what the
/// in-memory adapter scripts; what a service makes is told to other commands
/// through files of its container's `/tmp`.
fn fixture() -> Fixture<Host> {
    let host = Host::new("contract");
    let write = |content: &str| {
        // Whole or not there: `settle` may look while the service writes.
        sh(&format!(
            "mkdir -p out/sub && printf {content} > .new && mv .new out/sub/result.txt"
        ))
    };
    let service_kinds = "[ 'a', 40 ], [ 'b', 39 ]";
    let refused_service = format!(
        "my %k = map {{ @$_ }} ({service_kinds}); my $f = $k{{$ARGV[0]}}; \
         socket(my $s, $f, 1, 0); \
         open(my $d, '>', \"/tmp/$ARGV[0].done\") or die; close $d; \
         {} {} {} {} \
         open(my $e, '>', '/tmp/again.done') or die; close $e; sleep 1000;",
        await_file("/tmp/$ARGV[0].again"),
        sockets(VSOCK, 1),
        sockets(ALG, 3),
        sockets(KEY, 1),
    );
    let service = |which: &str, family: &str| RefusedService {
        command: command("/usr/bin/perl", &["-e", &refused_service, which]),
        refusal: socket_refusal(family, 1),
        settled: settled(&format!("/tmp/{which}.done")),
    };
    // The service holds a FIFO open, so `end` sees its exit as the end of
    // the FIFO, which it opened while the service was there.
    let ending = "unshare -U /bin/true; mkfifo /tmp/alive && exec 3<>/tmp/alive && \
                  : > /tmp/ending.done; until [ -e /tmp/end ]; do sleep 0.02; done";
    let end = "exec 4</tmp/alive && : > /tmp/end && cat <&4 && exit 0";
    let broker = Broker {
        name: BrokerName::parse("sql").expect("a valid name"),
        socket: host.broker_socket(),
    };
    Fixture {
        spec: spec(),
        limits: limits(),
        write: write("written"),
        path: path("out/sub/result.txt"),
        content: b"written".to_vec(),
        exit: sh("exit 3"),
        status: ExitStatus::Code(3),
        container: container("db", "rootfs-2"),
        plant: sh("mkdir -p /tmp/planted/sub && printf outside > /tmp/planted/sub/result.txt"),
        outside: b"outside".to_vec(),
        link: sh("mkdir -p out/sub && ln -s /tmp/planted/sub/result.txt out/sub/result.txt"),
        through: sh("ln -s /tmp/planted out"),
        broker,
        dependency: path("out"),
        nested: path("out/sub"),
        read: sh("cp out/sub/result.txt copied.txt"),
        copied: path("copied.txt"),
        overwrite: sh("printf overwritten > out/sub/result.txt"),
        overwritten: b"overwritten".to_vec(),
        relative: sh("mkdir -p out/sub && printf outside > sentinel.txt && \
             ln -s ../../sentinel.txt out/sub/result.txt"),
        print: sh("printf printed"),
        printed: b"printed".to_vec(),
        print_err: sh("printf printed >&2"),
        service: sh(
            "mkdir -p out/sub && printf written > .new && mv .new out/sub/result.txt && \
             exec sleep 1000",
        ),
        settle: sh("until [ -e out/sub/result.txt ]; do sleep 0.02; done"),
        hang: command("/usr/bin/sleep", &["20"]),
        hang_limits: Limits {
            wall_ms: 1_000,
            output_bytes: 1 << 20,
        },
        refused: command("/usr/bin/unshare", &["-U", "/bin/true"]),
        refusal: unshare_refusal(1),
        refused_zero: sh("unshare -U /bin/true; exit 0"),
        zero_refusal: unshare_refusal(2),
        // It ends by a fault: it is PID 1, and the kernel shields PID 1 from
        // a signal it sends itself.
        refused_kinds: perl(&format!(
            "{} {} {} unpack('p', pack('J', 1));",
            sockets(VSOCK, 1),
            sockets(ALG, 3),
            sockets(KEY, 2),
        )),
        kinds: vec![
            socket_refusal("AF_VSOCK", 1),
            socket_refusal("AF_ALG", 3),
            socket_refusal("AF_KEY", 2),
        ],
        refused_hang: perl(&format!("{} sleep 20;", sockets(VSOCK, 1))),
        hang_refusal: socket_refusal("AF_VSOCK", 1),
        refused_services: [service("a", "AF_VSOCK"), service("b", "AF_NFC")],
        again: sh(": > /tmp/a.again; until [ -e /tmp/again.done ]; do sleep 0.02; done"),
        after_again: vec![
            socket_refusal("AF_VSOCK", 2),
            socket_refusal("AF_ALG", 3),
            socket_refusal("AF_KEY", 1),
        ],
        ending_service: RefusedService {
            command: sh(ending),
            refusal: unshare_refusal(2),
            settled: settled("/tmp/ending.done"),
        },
        end: sh(end),
        unstartable: command("/usr/bin/no-such-program", &[]),
        // An unprivileged process may make the 0:0 whiteout (Linux 5.8);
        // the socket stays as a name once perl is gone (ADR-089, D4).
        skip: sh(
            "mkdir -p skips/a/y skips/e && printf x > skips/a/x && mkfifo skips/e.p && \
             mknod skips/w c 0 0 && perl -MIO::Socket::UNIX -e \
             'IO::Socket::UNIX->new(Type => SOCK_STREAM(), Local => \"skips/sock\", Listen => 1) \
             or die \"$!\"'",
        ),
        skipped: skipped(),
        adapter: host,
    }
}

/// The listing the fixture's `skip` leaves, in tree order: `skips/e.p`
/// before the empty `skips/e`, and `skips/a`, which holds a file, not
/// listed.
fn skipped() -> Vec<SkippedNode> {
    [
        ("skips/a/y", SkippedKind::EmptyDirectory),
        ("skips/e.p", SkippedKind::Fifo),
        ("skips/e", SkippedKind::EmptyDirectory),
        ("skips/sock", SkippedKind::Socket),
        ("skips/w", SkippedKind::Device),
    ]
    .into_iter()
    .map(|(path, kind)| SkippedNode {
        path: TreePath::parse(path.as_bytes()).expect("a tree path"),
        kind,
    })
    .collect()
}

/// The suite's `edit`: the workspace with one file set or removed.
fn edit(bytes: &[u8], at: &TreePath, content: Option<&[u8]>) -> Vec<u8> {
    let old = Workspace::decode(bytes, DEFAULT_MAX_NODES).expect("the fixture's workspace");
    let mut entries: BTreeMap<Vec<u8>, (TreePath, Kind, Vec<u8>)> = old
        .iter()
        .filter(|(path, _, _)| *path != at)
        .map(|(path, kind, data)| {
            (
                path.as_bytes().to_vec(),
                (path.clone(), kind, data.to_vec()),
            )
        })
        .collect();
    if let Some(content) = content {
        entries.insert(
            at.as_bytes().to_vec(),
            (at.clone(), Kind::File, content.to_vec()),
        );
    }
    Workspace::from_sorted(entries.into_values(), DEFAULT_MAX_NODES)
        .expect("an edited workspace")
        .encode()
}

/// The suite's `lose`: the supervisors of a pod's services stop.
fn lose(host: &Host, id: &SandboxId) {
    host.adapter
        .pod(id)
        .expect("a live pod")
        .lose_service_supervisors();
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn linux_sandbox_passes_contract() {
    let _runs = shared();
    let result: Result<(), Violation> = run(fixture, edit, lose);
    assert_eq!(result, Ok(()));
}

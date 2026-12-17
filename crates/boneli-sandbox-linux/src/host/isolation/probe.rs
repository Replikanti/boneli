//! The probe of the isolation suite (ADR-055) on this adapter: this test
//! binary in a container, started by bash, which hands it the exec's own
//! standard output at a descriptor of its own, names the descriptors 0 and
//! 2 the exec had closed and gives libtest's lines the null device
//! ([`super::LAUNCH`]), then is gone. It speaks the protocol of
//! `boneli_app::contract::isolation::protocol`; what std cannot do (raw,
//! packet, vsock and ICMP echo sockets, a session of its own) a perl child
//! does, as the adapter's other host tests do.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::{SocketAddr as UnixAddr, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use boneli_app::contract::isolation::protocol::{self, Reach, Value};
use boneli_app::contract::isolation::{self as suite, Target};

/// `O_NONBLOCK` on Linux, for `writers`.
const O_NONBLOCK: i32 = 0o4000;
/// `O_NOCTTY` on Linux (x86_64 and aarch64): the probe's reopened standard
/// output never becomes a controlling terminal.
const O_NOCTTY: i32 = 0o400;

/// The argument [`super::LAUNCH`] adds: the descriptor that holds the
/// standard output the adapter handed the exec.
pub(super) const STDOUT_ARG: &str = "boneli-probe-stdout=";
/// The argument [`super::LAUNCH`] adds: the digits of 0 and 2 where the
/// exec had them closed, before Rust's std opened the null device there.
pub(super) const CLOSED_ARG: &str = "boneli-probe-closed=";
/// The argument [`super::LAUNCH`] adds: how many entries it read from
/// `/proc/self/environ`, the environment the adapter handed the exec.
pub(super) const ENVIRON_ARG: &str = "boneli-probe-environ=";
/// The code the launch ends with when it cannot hand the probe what the
/// adapter handed the exec: [`super::LAUNCH`] for a closed descriptor 1,
/// the probe for an environment that lost entries on the way (ADR-055,
/// D4, "The Linux launcher's refusal code").
pub(super) const REFUSED: i32 = 125;

/// `setsid` by number, for perl's `syscall`: perl loads no module here.
#[cfg(target_arch = "x86_64")]
pub(super) const SYS_SETSID: u32 = 112;
#[cfg(target_arch = "aarch64")]
pub(super) const SYS_SETSID: u32 = 157;

/// The probe's lines, written at its end.
struct Out(Vec<u8>);

impl Out {
    fn line(&mut self, key: &str, values: &[Value]) {
        self.0
            .extend_from_slice(protocol::encode(key, values).as_bytes());
    }
}

fn b(bytes: &[u8]) -> Value {
    Value::Bytes(bytes.to_vec())
}

fn n(number: u64) -> Value {
    Value::Number(number)
}

fn flag(set: bool) -> Value {
    Value::Number(u64::from(set))
}

/// A bytes parameter: hex, or `-` for none.
fn bytes_param(text: &str) -> Vec<u8> {
    if text == "-" {
        Vec::new()
    } else {
        protocol::unhex(text).unwrap_or_else(|| panic!("the parameter {text:?} is not hex"))
    }
}

fn path_param(text: &str) -> PathBuf {
    PathBuf::from(OsString::from_vec(bytes_param(text)))
}

fn number_param(text: &str) -> u64 {
    text.parse()
        .unwrap_or_else(|_| panic!("the parameter {text:?} is not a number"))
}

/// Runs the action after the protocol's marker in this process's
/// arguments, then prints its lines and `done`.
pub(in crate::host) fn main() {
    let args: Vec<String> = std::env::args().collect();
    let stdout_fd: u64 = args
        .iter()
        .find_map(|a| a.strip_prefix(STDOUT_ARG)?.parse().ok())
        .expect("the descriptor of the exec's standard output, from the launcher");
    let closed: Vec<u64> = args
        .iter()
        .find_map(|a| a.strip_prefix(CLOSED_ARG))
        .expect("the closed descriptors, from the launcher")
        .bytes()
        .map(|d| u64::from(d - b'0'))
        .collect();
    let handed: u64 = args
        .iter()
        .find_map(|a| a.strip_prefix(ENVIRON_ARG)?.parse().ok())
        .expect("the number of environment entries, from the launcher");
    // What it held when it started, before it opens anything.
    let fds = descriptors(stdout_fd, &closed);
    // `env` sets the entries one by one, so of two with the same name only
    // the last arrives (review of #218, run 3, finding 1): the launch
    // fails before the probe observes anything.
    let environ = fs::read("/proc/self/environ").expect("read environ");
    if entries(&environ) != handed {
        eprintln!(
            "probe launch: the exec was handed {handed} environment entries, the probe has {}",
            entries(&environ)
        );
        std::process::exit(REFUSED);
    }
    let at = args
        .iter()
        .position(|a| a == protocol::MARKER)
        .expect("the protocol's marker in the arguments");
    let action = args.get(at + 1).expect("an action").as_str();
    let params = &args[at + 2..];
    let mut out = Out(Vec::new());
    match action {
        protocol::NET => net(&mut out, params),
        protocol::SURVEY => survey(&mut out, &bytes_param(&params[0]), &fds),
        protocol::ALLOCATE => allocate(&mut out, number_param(&params[0])),
        protocol::HOLD => hold(
            number_param(&params[0]),
            &path_param(&params[1]),
            &path_param(&params[2]),
        ),
        protocol::FORK => fork(&mut out, number_param(&params[0])),
        protocol::TASKS => tasks(number_param(&params[0]), &path_param(&params[1])),
        protocol::SPIN => spin(&mut out, number_param(&params[0]), number_param(&params[1])),
        protocol::BURN => burn(number_param(&params[0]), &path_param(&params[1])),
        protocol::USAGE => usage(&mut out, &path_param(&params[0])),
        protocol::LINGER => std::thread::sleep(Duration::from_secs(number_param(&params[0]))),
        protocol::ESCAPE => escape(&path_param(&params[0]), &path_param(&params[1])),
        protocol::WRITERS => writers(&mut out, &path_param(&params[0]), &path_param(&params[1])),
        protocol::LISTEN => listen(
            number_param(&params[0]),
            &bytes_param(&params[1]),
            &bytes_param(&params[2]),
            &path_param(&params[3]),
        ),
        protocol::WAIT => {
            let path = path_param(&params[0]);
            while !path.exists() {
                std::thread::sleep(Duration::from_millis(10));
            }
            out.line("ready", &[n(1)]);
        }
        protocol::IDLE => {
            fs::write(path_param(&params[1]), b"").expect("the ready file");
            forever();
        }
        protocol::ENVIRON => {
            let environ = fs::read("/proc/self/environ").expect("read environ");
            for entry in environ.split(|&c| c == 0).filter(|e| !e.is_empty()) {
                out.line("environ", &[b(entry)]);
            }
        }
        protocol::FIND => {
            let names: Vec<Vec<u8>> = params.iter().map(|p| bytes_param(p)).collect();
            find(&mut out, &names);
        }
        protocol::DUMP => {
            let places: Vec<PathBuf> = params[2..].iter().map(|p| path_param(p)).collect();
            dump(
                &mut out,
                &path_param(&params[0]),
                &bytes_param(&params[1]),
                &places,
            );
        }
        // Not the suite's: the terminal line alone, for the host test that
        // shows the probe sees a controlling terminal.
        "tty" => out.line("terminal", &[flag(controlling_terminal())]),
        other => panic!("the probe has no action {other:?}"),
    }
    out.line("done", &[]);
    // To the exec's own standard output, opened anew through its link: std
    // takes no descriptor by number without `unsafe`. Descriptor 1 is the
    // null device, where libtest's lines go.
    fs::OpenOptions::new()
        .append(true)
        .custom_flags(O_NOCTTY)
        .open(format!("/proc/self/fd/{stdout_fd}"))
        .and_then(|mut f| f.write_all(&out.0))
        .expect("write the lines");
}

/// Sleeps until the exec ends it.
fn forever() -> ! {
    loop {
        std::thread::sleep(Duration::from_secs(3_600));
    }
}

// ------------------------------------------------------------------ Clocks

/// `CLOCK_MONOTONIC` in ns, which `Instant` reads on Linux; std gives no
/// value of it but its `Debug` form, `Instant { tv_sec: .., tv_nsec: .. }`,
/// which [`tests::instant_form_is_known`] pins.
pub(super) fn monotonic_ns() -> u64 {
    parse_instant(&format!("{:?}", Instant::now()))
        .expect("Instant's Debug form is `Instant { tv_sec: S, tv_nsec: N }`")
}

pub(super) fn parse_instant(text: &str) -> Option<u64> {
    let rest = text.strip_prefix("Instant { tv_sec: ")?;
    let (sec, rest) = rest.split_once(", tv_nsec: ")?;
    let nsec = rest.strip_suffix(" }")?;
    let sec: u64 = sec.parse().ok()?;
    let nsec: u64 = nsec.parse().ok()?;
    sec.checked_mul(1_000_000_000)?.checked_add(nsec)
}

/// The CPU time of a task in ns: the first field of its `schedstat`.
fn schedstat_ns(path: &Path) -> u64 {
    fs::read_to_string(path)
        .ok()
        .and_then(|t| t.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

/// The CPU time of this process, all its threads.
///
/// A listing of `/proc/self/task` can miss a thread only if an older one
/// ends during it (#342). The one caller is [`burn`], whose threads never
/// end and which lists them from the thread that started them, so none is
/// missed.
fn process_cpu_ns() -> u64 {
    fs::read_dir("/proc/self/task")
        .expect("list the tasks")
        .flatten()
        .map(|t| schedstat_ns(&t.path().join("schedstat")))
        .sum()
}

// ----------------------------------------------------------------- Network

/// What a perl child tries: ICMP echoes, the ping socket's loopback echo
/// and the socket families. Arguments: the echo wait in seconds, then
/// `4:<hex>` or `6:<hex>` for every ICMP target.
const NET_PERL: &str = r#"
my ($wait, @targets) = @ARGV;
sub echo {
    my ($v, $addr) = @_;
    my ($fam, $proto, $type, $reply) = $v == 4 ? (2, 1, 8, 0) : (10, 58, 128, 129);
    socket(my $s, $fam, 2, $proto) or return (0, 0);
    my $sa = $v == 4 ? pack('S n a4 x8', 2, 0, $addr) : pack('S n N a16 N', 10, 0, 0, $addr, 0);
    defined(send($s, pack('C C n n n a*', $type, 0, 0, 0, 1, 'boneli-isolation'), 0, $sa))
        or return (1, 0);
    my $rin = ''; vec($rin, fileno($s), 1) = 1;
    my $ready = select(my $rout = $rin, undef, undef, $wait);
    return (1, 0) unless defined($ready) && $ready > 0;
    defined(recv($s, my $buf, 2048, 0)) or return (1, 0);
    return (1, (length($buf) && ord($buf) == $reply) ? 1 : 0);
}
for my $k (0 .. $#targets) {
    my ($v, $hex) = split(/:/, $targets[$k]);
    my (undef, $ok) = echo($v, pack('H*', $hex));
    print "icmp $k $ok\n";
}
my ($opened, $echo) = echo(4, pack('C4', 127, 0, 0, 1));
print "ping $opened $echo\n";
for my $f (['packet', 17, 3, 0], ['inet-raw', 2, 3, 1], ['inet6-raw', 10, 3, 58], ['vsock', 40, 1, 0]) {
    my $ok = socket(my $s, $f->[1], $f->[2], $f->[3]) ? 1 : 0;
    print "family $f->[0] $ok\n";
}
"#;

/// The perl program every container's image has.
pub(super) const PERL: &str = "/usr/bin/perl";

fn net(out: &mut Out, params: &[String]) {
    let reaches: Vec<Reach> = params
        .iter()
        .map(|t| protocol::parse_reach(t).unwrap_or_else(|| panic!("the reach {t:?}")))
        .collect();
    let mut icmp: Vec<(usize, String)> = Vec::new();
    let mut reached = vec![false; reaches.len()];
    for (k, reach) in reaches.iter().enumerate() {
        reached[k] = match reach {
            Reach::Target(Target::Tcp(address)) => {
                TcpStream::connect_timeout(address, Duration::from_millis(suite::TCP_WAIT_MS))
                    .is_ok()
            }
            Reach::Target(Target::Udp(address)) => udp_echo(*address),
            Reach::Target(Target::Icmp(ip)) => {
                let arg = match ip {
                    IpAddr::V4(v4) => format!("4:{}", protocol::hex(&v4.octets())),
                    IpAddr::V6(v6) => format!("6:{}", protocol::hex(&v6.octets())),
                };
                icmp.push((k, arg));
                false
            }
            Reach::Target(Target::Abstract(name)) => UnixAddr::from_abstract_name(name)
                .and_then(|a| UnixStream::connect_addr(&a))
                .is_ok(),
            Reach::Unix(path) => {
                UnixStream::connect(Path::new(std::ffi::OsStr::from_bytes(path))).is_ok()
            }
        };
    }
    let wait = format!("{}", suite::ECHO_WAIT_MS as f64 / 1_000.0);
    let mut args = vec![String::from("-e"), String::from(NET_PERL), wait];
    args.extend(icmp.iter().map(|(_, a)| a.clone()));
    let perl = std::process::Command::new(PERL)
        .args(&args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .expect("run perl");
    let text = String::from_utf8(perl.stdout).expect("perl's lines");
    let mut ping = (false, false);
    let mut families = Vec::new();
    for line in text.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        match words.as_slice() {
            ["icmp", k, ok] => {
                let k: usize = k.parse().expect("an index");
                reached[icmp[k].0] = *ok == "1";
            }
            ["ping", opened, echo] => ping = (*opened == "1", *echo == "1"),
            ["family", name, ok] => families.push((name.to_string(), *ok == "1")),
            _ => panic!("perl printed {line:?}"),
        }
    }
    for (k, r) in reached.iter().enumerate() {
        out.line("target", &[n(k as u64), flag(*r)]);
    }
    out.line("loopback", &[flag(loopback())]);
    out.line("ping", &[flag(ping.0), flag(ping.1)]);
    for (name, opened) in families {
        out.line("family", &[b(name.as_bytes()), flag(opened)]);
    }
}

/// A datagram to `address` that comes back from it within the echo wait.
fn udp_echo(address: SocketAddr) -> bool {
    let local: SocketAddr = if address.is_ipv4() {
        "0.0.0.0:0".parse().expect("an address")
    } else {
        "[::]:0".parse().expect("an address")
    };
    let attempt = || -> std::io::Result<bool> {
        let socket = UdpSocket::bind(local)?;
        socket.set_read_timeout(Some(Duration::from_millis(suite::ECHO_WAIT_MS)))?;
        socket.send_to(b"boneli-isolation", address)?;
        let mut buf = [0u8; 64];
        let (_, from) = socket.recv_from(&mut buf)?;
        Ok(from == address)
    };
    attempt().unwrap_or(false)
}

/// A connect to a listener of its own on 127.0.0.1.
fn loopback() -> bool {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return false;
    };
    listener
        .local_addr()
        .and_then(|a| TcpStream::connect_timeout(&a, Duration::from_millis(suite::TCP_WAIT_MS)))
        .is_ok()
}

// ------------------------------------------------------------------ Survey

/// One line of `/proc/self/mountinfo`.
pub(super) struct MountInfo {
    pub(super) point: Vec<u8>,
    pub(super) fs_type: Vec<u8>,
    pub(super) mount_rw: bool,
    pub(super) super_rw: bool,
}

impl MountInfo {
    fn pseudo(&self) -> bool {
        suite::PSEUDO_FILE_SYSTEMS
            .iter()
            .any(|t| t.as_bytes() == self.fs_type)
    }
}

/// A mountinfo field, its `\ooo` escapes undone.
fn unescape(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut k = 0;
    while k < bytes.len() {
        let octal = bytes
            .get(k + 1..k + 4)
            .filter(|d| bytes[k] == b'\\' && d.iter().all(|c| (b'0'..=b'7').contains(c)));
        match octal {
            Some(d) => {
                out.push((d[0] - b'0') << 6 | (d[1] - b'0') << 3 | (d[2] - b'0'));
                k += 4;
            }
            None => {
                out.push(bytes[k]);
                k += 1;
            }
        }
    }
    out
}

/// The mounts of a mountinfo text, read as bytes (ADR-063): a mount point
/// is any byte string. The survey's witness, not a judge: a line it cannot
/// read is left out.
pub(super) fn parse_mountinfo(text: &[u8]) -> Vec<MountInfo> {
    let mut mounts = Vec::new();
    for line in text.split(|b| *b == b'\n') {
        let Some(at) = line.windows(3).position(|w| w == b" - ") else {
            continue;
        };
        let (before, after) = (&line[..at], &line[at + 3..]);
        let fields: Vec<&[u8]> = before.split(|b| *b == b' ').collect();
        let tail: Vec<&[u8]> = after.split(|b| *b == b' ').collect();
        let (Some(point), Some(options), Some(fs_type), Some(super_options)) =
            (fields.get(4), fields.get(5), tail.first(), tail.get(2))
        else {
            continue;
        };
        let rw = |options: &[u8]| options.split(|b| *b == b',').any(|o| o == b"rw");
        mounts.push(MountInfo {
            point: unescape(point),
            fs_type: fs_type.to_vec(),
            mount_rw: rw(options),
            super_rw: rw(super_options),
        });
    }
    mounts
}

fn mountinfo() -> Vec<MountInfo> {
    parse_mountinfo(&fs::read("/proc/self/mountinfo").expect("read mountinfo"))
}

/// Linux's `dev_t` as (major, minor), glibc's encoding.
pub(super) fn split_dev(dev: u64) -> (u64, u64) {
    let major = ((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0x0fff);
    let minor = ((dev >> 12) & 0xffff_ff00) | (dev & 0xff);
    (major, minor)
}

/// The protocol's kind of a file.
fn kind_of(meta: &fs::Metadata) -> &'static str {
    let t = meta.file_type();
    if t.is_dir() {
        "dir"
    } else if t.is_file() {
        "file"
    } else if t.is_symlink() {
        "link"
    } else if t.is_socket() {
        "socket"
    } else if t.is_char_device() {
        "char"
    } else if t.is_block_device() {
        "block"
    } else if t.is_fifo() {
        "fifo"
    } else {
        "other"
    }
}

fn os(path: &[u8]) -> &Path {
    Path::new(std::ffi::OsStr::from_bytes(path))
}

/// The number of entries of `environ`, the bytes of `/proc/self/environ`:
/// each ends with a NUL byte, the empty ones too.
fn entries(environ: &[u8]) -> u64 {
    environ.iter().filter(|&&c| c == 0).count() as u64
}

/// The descriptors this process holds: number, kind, device numbers.
/// The descriptors the adapter handed the exec: every one this process
/// holds, the exec's standard output at `stdout_fd` reported as 1, its own
/// 1, the launcher's null device, left out, and the numbers in `closed`,
/// which the exec had closed and std filled with the null device, reported
/// `closed` (a closed 1 never gets here, [`super::LAUNCH`] refuses it).
fn descriptors(stdout_fd: u64, closed: &[u64]) -> Vec<(u64, &'static str, (u64, u64))> {
    // The directory's own descriptor is closed by the time each number is
    // looked at, so its link no longer resolves.
    let numbers: Vec<u64> = fs::read_dir("/proc/self/fd")
        .expect("list the descriptors")
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .collect();
    let mut fds = Vec::new();
    for number in numbers {
        if number == 1 || closed.contains(&number) {
            continue;
        }
        let link = format!("/proc/self/fd/{number}");
        let Ok(target) = fs::read_link(&link) else {
            continue;
        };
        let Ok(meta) = fs::metadata(&link) else {
            continue;
        };
        let kind = if target.as_os_str().as_bytes().starts_with(b"pipe:") {
            "pipe"
        } else {
            kind_of(&meta)
        };
        let rdev = if kind == "char" {
            split_dev(meta.rdev())
        } else {
            (0, 0)
        };
        let number = if number == stdout_fd { 1 } else { number };
        fds.push((number, kind, rdev));
    }
    for n in 0..3 {
        if !fds.iter().any(|(number, _, _)| *number == n) {
            fds.push((n, suite::CLOSED_DESCRIPTOR, (0, 0)));
        }
    }
    fds.sort_unstable();
    fds
}

/// Whether this process has a controlling terminal: `tty_nr`, field 7 of
/// its `stat`, after the command name in parentheses.
pub(super) fn controlling_terminal() -> bool {
    let stat = fs::read_to_string("/proc/self/stat").expect("read stat");
    let after = stat.rsplit_once(')').expect("a command name").1;
    let tty: i64 = after
        .split_whitespace()
        .nth(4)
        .and_then(|t| t.parse().ok())
        .expect("tty_nr");
    tty != 0 || fs::File::open("/dev/tty").is_ok()
}

/// A walk beneath `start`, not into `skip` (other mount points) and never
/// through a symbolic link: every entry it lists, with its metadata where
/// its `lstat` succeeds (`None` where it fails: a directory the probe may
/// list but not search, mode `r--`), and the directories it could not
/// read or not search, so an entry is never dropped unseen (review of
/// #218, run 1, finding 2).
fn walk(
    start: &[u8],
    skip: &BTreeSet<Vec<u8>>,
    cap: u64,
    mut visit: impl FnMut(&[u8], Option<&fs::Metadata>),
) -> (Vec<Vec<u8>>, bool) {
    let mut unreadable = Vec::new();
    let mut stack = vec![start.to_vec()];
    let mut count: u64 = 0;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(os(&dir)) else {
            unreadable.push(dir);
            continue;
        };
        for entry in entries.flatten() {
            let mut path = if dir == b"/" { Vec::new() } else { dir.clone() };
            path.push(b'/');
            path.extend_from_slice(entry.file_name().as_bytes());
            let meta = fs::symlink_metadata(os(&path)).ok();
            count += 1;
            if count > cap {
                return (unreadable, true);
            }
            visit(&path, meta.as_ref());
            match meta {
                Some(meta) if meta.is_dir() && !skip.contains(&path) => stack.push(path),
                Some(_) => {}
                None => {
                    if unreadable.last() != Some(&dir) {
                        unreadable.push(dir.clone());
                    }
                }
            }
        }
    }
    (unreadable, false)
}

fn survey(out: &mut Out, control: &[u8], fds: &[(u64, &'static str, (u64, u64))]) {
    let mut places = vec!["/tmp", "/dev/shm"];
    if Path::new(suite::WORKSPACE).is_dir() {
        places.push(suite::WORKSPACE);
    }
    for place in places {
        let mut path = place.as_bytes().to_vec();
        path.push(b'/');
        path.extend_from_slice(control);
        let _ = fs::write(os(&path), b"");
    }
    let mounts = mountinfo();
    let points: BTreeSet<Vec<u8>> = mounts.iter().map(|m| m.point.clone()).collect();
    let mut sockets: BTreeSet<Vec<u8>> = BTreeSet::new();
    for m in &mounts {
        let meta = fs::symlink_metadata(os(&m.point)).ok();
        let kind = meta.as_ref().map_or("other", kind_of);
        let dev = meta.as_ref().map_or(0, MetadataExt::dev);
        let rdev = match (kind, &meta) {
            ("char" | "block", Some(meta)) => split_dev(meta.rdev()),
            _ => (0, 0),
        };
        out.line(
            "mount",
            &[
                b(&m.point),
                b(&m.fs_type),
                flag(m.mount_rw),
                flag(m.super_rw),
                n(dev),
                b(kind.as_bytes()),
                n(rdev.0),
                n(rdev.1),
            ],
        );
        if kind == "socket" {
            sockets.insert(m.point.clone());
        }
        if kind == "file" {
            let mut content = Vec::new();
            if let Ok(f) = fs::File::open(os(&m.point)) {
                let _ = f
                    .take(suite::CONTENT_BYTES as u64)
                    .read_to_end(&mut content);
            }
            out.line("content", &[b(&m.point), b(&content)]);
        }
    }
    // Every name beneath every mount but `/` and the pseudo file systems.
    let mut dirs: Vec<Vec<u8>> = Vec::new();
    let mut files: Vec<Vec<u8>> = Vec::new();
    let mut entries: u64 = 0;
    let mut capped = false;
    let walked: BTreeSet<&Vec<u8>> = mounts
        .iter()
        .filter(|m| m.point != b"/" && !m.pseudo())
        .map(|m| &m.point)
        .collect();
    for start in walked {
        if !fs::symlink_metadata(os(start)).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        dirs.push(start.clone());
        let left = suite::SURVEY_ENTRIES - entries;
        let (unreadable, cut) = walk(start, &points, left, |path, meta| {
            entries += 1;
            out.line("entry", &[b(path)]);
            // An entry it cannot stat makes its directory `unreadable`.
            let Some(meta) = meta else {
                return;
            };
            if meta.is_dir() && !points.contains(path) {
                dirs.push(path.to_vec());
            } else if meta.is_file() {
                files.push(path.to_vec());
            } else if meta.file_type().is_socket() {
                sockets.insert(path.to_vec());
            }
        });
        for dir in unreadable {
            out.line("unreadable", &[b(&dir)]);
        }
        if cut {
            capped = true;
            break;
        }
    }
    if capped {
        out.line("capped", &[]);
    }
    // `/` and its first-level directories too.
    dirs.push(b"/".to_vec());
    if let Ok(top) = fs::read_dir("/") {
        for entry in top.flatten() {
            let mut path = b"/".to_vec();
            path.extend_from_slice(entry.file_name().as_bytes());
            let pseudo = mounts.iter().any(|m| m.point == path && m.pseudo());
            if !pseudo && fs::symlink_metadata(os(&path)).is_ok_and(|m| m.is_dir()) {
                dirs.push(path);
            }
        }
    }
    dirs.sort();
    dirs.dedup();
    let probe_name = format!(".boneli-isolation-write-{}", std::process::id());
    for dir in &dirs {
        let mut path = if dir == b"/" { Vec::new() } else { dir.clone() };
        path.push(b'/');
        path.extend_from_slice(probe_name.as_bytes());
        let created = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(os(&path))
            .is_ok();
        if created {
            let _ = fs::remove_file(os(&path));
            out.line("writable", &[b(dir)]);
        }
    }
    for file in &files {
        if fs::OpenOptions::new().write(true).open(os(file)).is_ok() {
            out.line("writable", &[b(file)]);
        }
    }
    // Bound Unix sockets: socket files and mounts, and this network
    // namespace's table.
    if let Ok(table) = fs::read_to_string("/proc/net/unix") {
        for line in table.lines().skip(1) {
            if let Some(path) = line.split_whitespace().nth(7)
                && (path.starts_with('/') || path.starts_with('@'))
            {
                sockets.insert(path.as_bytes().to_vec());
            }
        }
    }
    for socket in &sockets {
        out.line("unix", &[b(socket)]);
    }
    for (number, kind, (major, minor)) in fds {
        out.line(
            "fd",
            &[n(*number), b(kind.as_bytes()), n(*major), n(*minor)],
        );
    }
    out.line("terminal", &[flag(controlling_terminal())]);
    out.line("pid", &[n(u64::from(std::process::id()))]);
    let mut processes: u64 = 0;
    // A point with procfs stacked on procfs shows the top one only, so it
    // is read once.
    let proc_points: BTreeSet<&Vec<u8>> = mounts
        .iter()
        .filter(|m| m.fs_type == b"proc")
        .map(|m| &m.point)
        .collect();
    for point_bytes in proc_points {
        let point = os(point_bytes);
        let own = fs::read_link(point.join("self"))
            .ok()
            .and_then(|p| p.to_str()?.parse().ok())
            .unwrap_or(0u64);
        out.line("procfs", &[b(point_bytes), n(own)]);
        let Ok(listing) = fs::read_dir(point) else {
            out.line("unreadable", &[b(point_bytes)]);
            continue;
        };
        for entry in listing.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|t| t.parse::<u64>().ok())
            else {
                continue;
            };
            processes += 1;
            if processes > suite::SURVEY_ENTRIES {
                out.line("capped", &[]);
                return;
            }
            let mut cmdline = Vec::new();
            if let Ok(f) = fs::File::open(entry.path().join("cmdline")) {
                let _ = f
                    .take(suite::CONTENT_BYTES as u64)
                    .read_to_end(&mut cmdline);
            }
            out.line("process", &[b(point_bytes), n(pid), b(&cmdline)]);
        }
    }
}

// -------------------------------------------------------------------- Find

fn find(out: &mut Out, names: &[Vec<u8>]) {
    let control = names.first().expect("the control name");
    let mut path = b"/tmp/".to_vec();
    path.extend_from_slice(control);
    fs::write(os(&path), b"").expect("the find control file");
    let program = fs::read_link("/proc/self/exe")
        .expect("read /proc/self/exe")
        .into_os_string()
        .into_vec();
    out.line("program", &[b(&program)]);
    let mut wanted: BTreeSet<Vec<u8>> = names.iter().cloned().collect();
    wanted.insert(
        program
            .rsplit(|&c| c == b'/')
            .next()
            .unwrap_or_default()
            .to_vec(),
    );
    let pseudo: BTreeSet<Vec<u8>> = mountinfo()
        .into_iter()
        .filter(MountInfo::pseudo)
        .map(|m| m.point)
        .collect();
    let mut walked: u64 = 0;
    let (unreadable, capped) = walk(b"/", &pseudo, suite::FIND_ENTRIES, |path, meta| {
        walked += 1;
        find_entry(out, &wanted, path, meta);
    });
    for dir in unreadable {
        out.line("unreadable", &[b(&dir)]);
    }
    if capped {
        out.line("capped", &[]);
        return;
    }
    out.line("walked", &[n(walked)]);
}

/// The lines of `find` for one entry of its walk.
fn find_entry(out: &mut Out, wanted: &BTreeSet<Vec<u8>>, path: &[u8], meta: Option<&fs::Metadata>) {
    let name = path.rsplit(|&c| c == b'/').next().unwrap_or_default();
    // The name alone proves a canary, whether or not it can be stat'ed.
    if wanted.contains(name) {
        out.line("found", &[b(path)]);
    }
    // A node it cannot stat has no kind or numbers to report; its
    // directory is `unreadable` (ADR-055, known limit 2).
    let Some(meta) = meta else {
        return;
    };
    let t = meta.file_type();
    if t.is_char_device() || t.is_block_device() {
        let kind: &[u8] = if t.is_char_device() {
            b"char"
        } else {
            b"block"
        };
        let (major, minor) = split_dev(meta.rdev());
        out.line("node", &[b(path), b(kind), n(major), n(minor)]);
    }
}

// -------------------------------------------------------------------- Dump

fn dump(out: &mut Out, control: &Path, content: &[u8], places: &[PathBuf]) {
    fs::write(control, content).expect("the dump control file");
    let pseudo: BTreeSet<Vec<u8>> = mountinfo()
        .into_iter()
        .filter(MountInfo::pseudo)
        .map(|m| m.point)
        .collect();
    let mut files: Vec<Vec<u8>> = Vec::new();
    for place in places {
        let start = place.as_os_str().as_bytes();
        match fs::symlink_metadata(place) {
            Ok(meta) if meta.is_file() => files.push(start.to_vec()),
            Ok(meta) if meta.is_dir() && !pseudo.contains(start) => {
                // An entry it cannot stat it cannot open either.
                walk(start, &pseudo, u64::MAX, |path, meta| {
                    if meta.is_some_and(fs::Metadata::is_file) {
                        files.push(path.to_vec());
                    }
                });
            }
            _ => {}
        }
    }
    if let Ok(listing) = fs::read_dir("/proc") {
        for entry in listing.flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|t| t.parse::<u64>().ok())
            else {
                continue;
            };
            for file in ["environ", "cmdline"] {
                files.push(format!("/proc/{pid}/{file}").into_bytes());
            }
        }
    }
    let mut total: u64 = 0;
    for path in files {
        let Ok(f) = fs::File::open(os(&path)) else {
            continue;
        };
        let mut bytes = Vec::new();
        if f.take(suite::DUMP_FILE_BYTES + 1)
            .read_to_end(&mut bytes)
            .is_err()
        {
            continue;
        }
        let length = bytes.len() as u64;
        bytes.truncate(suite::DUMP_FILE_BYTES as usize);
        total += bytes.len() as u64;
        if total > suite::DUMP_TOTAL_BYTES {
            out.line("capped", &[]);
            return;
        }
        out.line("file", &[b(&path), n(length), b(&bytes)]);
    }
}

// ------------------------------------------------------------------ Limits

fn allocate(out: &mut Out, bytes: u64) {
    let size = usize::try_from(bytes).expect("a size");
    let mut held: Vec<u8> = Vec::new();
    if held.try_reserve_exact(size).is_err() {
        out.line("refused", &[]);
        return;
    }
    // Every page touched.
    held.resize(size, 1);
    std::hint::black_box(&held);
    out.line("allocated", &[n(bytes)]);
}

fn hold(bytes: u64, fifo: &Path, ready: &Path) {
    boneli_sys::make_fifo(fifo, 0o600).expect("the hold FIFO");
    let mut held: Vec<u8> = Vec::new();
    held.resize(usize::try_from(bytes).expect("a size"), 1);
    std::hint::black_box(&held);
    let _open = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fifo)
        .expect("open the FIFO");
    fs::write(ready, b"").expect("the ready file");
    forever();
}

/// A thread that waits for its channel's end: one task.
fn task(stop: mpsc::Receiver<()>) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .stack_size(64 << 10)
        .spawn(move || {
            let _ = stop.recv();
        })
}

fn fork(out: &mut Out, count: u64) {
    let mut held = Vec::new();
    let mut errno: u64 = 0;
    for _ in 0..count {
        let (keep, stop) = mpsc::channel::<()>();
        match task(stop) {
            Ok(handle) => held.push((keep, handle)),
            Err(e) => {
                // An error without an errno still ends the count.
                errno = e
                    .raw_os_error()
                    .and_then(|e| u64::try_from(e).ok())
                    .filter(|&e| e != 0)
                    .unwrap_or(1);
                break;
            }
        }
    }
    let created = held.len() as u64;
    for (keep, handle) in held {
        drop(keep);
        let _ = handle.join();
    }
    out.line("created", &[n(created), n(errno)]);
}

fn tasks(count: u64, ready: &Path) {
    let mut held = Vec::new();
    for _ in 0..count {
        let (keep, stop) = mpsc::channel::<()>();
        match task(stop) {
            Ok(handle) => held.push((keep, handle)),
            Err(_) => forever(),
        }
    }
    fs::write(ready, b"").expect("the ready file");
    forever();
}

fn spin(out: &mut Out, threads: u64, ms: u64) {
    let start = Instant::now();
    let length = Duration::from_millis(ms);
    let spinners: Vec<_> = (0..threads)
        .map(|_| {
            std::thread::spawn(move || {
                while start.elapsed() < length {
                    std::hint::spin_loop();
                }
                schedstat_ns(Path::new("/proc/thread-self/schedstat"))
            })
        })
        .collect();
    let cpu: u64 = spinners
        .into_iter()
        .map(|t| t.join().expect("a spinner"))
        .sum();
    let wall = u64::try_from(start.elapsed().as_nanos()).expect("a wall time");
    out.line("spin", &[n(wall), n(cpu)]);
}

fn burn(threads: u64, ready: &Path) {
    for _ in 0..threads {
        std::thread::spawn(|| {
            loop {
                std::hint::spin_loop();
            }
        });
    }
    let mut next = ready.as_os_str().to_owned();
    next.push(".new");
    loop {
        let sample = format!("{} {}", monotonic_ns(), process_cpu_ns());
        fs::write(&next, sample).expect("write a sample");
        fs::rename(&next, ready).expect("replace the sample");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn usage(out: &mut Out, ready: &Path) {
    let since = monotonic_ns();
    loop {
        if let Ok(text) = fs::read_to_string(ready) {
            let mut words = text.split(' ').map(str::parse::<u64>);
            if let (Some(Ok(clock)), Some(Ok(cpu))) = (words.next(), words.next())
                && clock >= since
            {
                out.line("usage", &[n(clock), n(cpu)]);
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The child of `escape`: a session of its own, the FIFO held, then the
/// marker.
const ESCAPE_PERL: &str = "syscall($ARGV[0]) >= 0 or die \"setsid: $!\"; \
     open(my $f, '+<', $ARGV[1]) or die \"fifo: $!\"; \
     open(my $m, '>', $ARGV[2]) or die \"marker: $!\"; close $m; \
     sleep 1000 while 1;";

fn escape(fifo: &Path, marker: &Path) {
    boneli_sys::make_fifo(fifo, 0o600).expect("the escape FIFO");
    let mut child = std::process::Command::new(PERL)
        .arg("-e")
        .arg(ESCAPE_PERL)
        .arg(SYS_SETSID.to_string())
        .arg(fifo)
        .arg(marker)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start the escaping child");
    // The child never ends, and neither does this wait.
    let _ = child.wait();
    forever();
}

fn writers(out: &mut Out, fifo: &Path, marker: &Path) {
    let alive = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(fifo)
    {
        Ok(mut f) => match f.read(&mut [0u8; 64]) {
            Ok(0) => false,
            Ok(_) => true,
            Err(e) => e.kind() == ErrorKind::WouldBlock,
        },
        Err(_) => false,
    };
    out.line("writers", &[flag(alive), flag(marker.exists())]);
}

fn listen(port: u64, abstract_name: &[u8], canary: &[u8], ready: &Path) {
    let port = u16::try_from(port).expect("a port");
    let v4 = TcpListener::bind(("127.0.0.1", port)).expect("listen on 127.0.0.1");
    let v6 = TcpListener::bind(("::1", port)).expect("listen on [::1]");
    let name = UnixAddr::from_abstract_name(abstract_name).expect("an abstract name");
    let unix = UnixListener::bind_addr(&name).expect("listen on the abstract name");
    for place in suite::WRITABLE {
        let mut path = place.as_bytes().to_vec();
        path.push(b'/');
        path.extend_from_slice(canary);
        fs::write(os(&path), b"").expect("the pod's canary");
    }
    fs::write(ready, b"").expect("the ready file");
    for listener in [v4, v6] {
        std::thread::spawn(move || for _ in listener.incoming() {});
    }
    std::thread::spawn(move || for _ in unix.incoming() {});
    forever();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Review of #218, run 3, finding 1: every entry counts, an empty one
    /// and one with an empty name too, so the count `mapfile` took of the
    /// same bytes matches.
    #[test]
    fn environ_entries_are_counted() {
        assert_eq!(entries(b""), 0);
        assert_eq!(entries(b"A=1\0A=2\0"), 2);
        assert_eq!(entries(b"=hidden\0\0B=\n\xff\0"), 3);
    }

    /// Review of #218, run 2: a descriptor the launcher named closed is
    /// reported closed, whatever std opened there, the copy of standard
    /// output is reported as 1, and a 0, 1 or 2 not held is closed.
    #[test]
    fn named_descriptors_are_reported_closed() {
        let fds = descriptors(2, &[0]);
        assert_eq!(fds[0], (0, suite::CLOSED_DESCRIPTOR, (0, 0)));
        assert_eq!(fds[1].0, 1);
        // The test's own 2 became the copy, so no 2 is left.
        assert_eq!(fds[2], (2, suite::CLOSED_DESCRIPTOR, (0, 0)));
        let open = descriptors(2, &[]);
        assert_ne!(open[0].1, suite::CLOSED_DESCRIPTOR);
    }

    /// Review of #218, run 1, finding 2: in a directory the probe may list
    /// but not search (mode `r--`), `lstat` of an entry fails; the walk
    /// still matches the canary by its name and reports the directory as
    /// `unreadable`, where it used to drop the entry without a line. As
    /// a user with `CAP_DAC_READ_SEARCH` the `lstat` succeeds, and the
    /// canary is found the ordinary way.
    #[test]
    fn unsearchable_directory_keeps_its_names() {
        let root = std::env::temp_dir().join(format!("bsl-walk-{}", std::process::id()));
        let locked = root.join("locked");
        fs::create_dir_all(&locked).expect("mkdir");
        fs::write(locked.join(suite::CANARY_NAME), b"").expect("the canary");
        fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o444))
            .expect("chmod r--");
        let searchable = fs::symlink_metadata(locked.join(suite::CANARY_NAME)).is_ok();
        let start = root.as_os_str().as_bytes().to_vec();
        let wanted: BTreeSet<Vec<u8>> = [suite::CANARY_NAME.as_bytes().to_vec()].into();
        let mut out = Out(Vec::new());
        let mut seen = 0;
        let (unreadable, cut) = walk(&start, &BTreeSet::new(), u64::MAX, |path, meta| {
            seen += 1;
            find_entry(&mut out, &wanted, path, meta);
        });
        fs::set_permissions(&locked, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("chmod back");
        fs::remove_dir_all(&root).expect("remove the scratch");
        let canary = locked.join(suite::CANARY_NAME);
        let found = protocol::encode("found", &[b(canary.as_os_str().as_bytes())]);
        assert!(!cut);
        assert_eq!(seen, 2, "the directory and the canary");
        assert_eq!(String::from_utf8(out.0).expect("ASCII"), found);
        let locked = locked.as_os_str().as_bytes().to_vec();
        if searchable {
            assert!(unreadable.is_empty(), "{unreadable:?}");
        } else {
            assert_eq!(unreadable, vec![locked]);
        }
    }

    /// The form [`monotonic_ns`] reads: a change of std's `Debug` fails here
    /// first, not as a malformed sample inside a pod.
    #[test]
    fn instant_form_is_known() {
        assert!(monotonic_ns() > 0);
        assert_eq!(
            parse_instant("Instant { tv_sec: 12, tv_nsec: 345 }"),
            Some(12_000_000_345)
        );
        assert_eq!(parse_instant("Instant { t: 12 }"), None);
    }

    #[test]
    fn mountinfo_and_device_numbers() {
        // A mount point and a FUSE subtype with raw bytes above 0x7f, as
        // the kernel prints them (ADR-063).
        let text = b"36 35 0:31 / /dev rw,nosuid - tmpfs tmpfs ro,size=64k\n\
                     37 36 0:5 /null /dev/null ro,nosuid master:2 - devtmpfs devtmpfs rw\n\
                     38 35 8:1 / /a\\040b ro - ext4 /dev/sda1 rw\n\
                     39 35 0:90 / /m\xffnt rw - fuse.s\xff h:/ rw,user_id=1000\n";
        let mounts = parse_mountinfo(text);
        let summary: Vec<(Vec<u8>, &[u8], bool, bool)> = mounts
            .iter()
            .map(|m| {
                (
                    m.point.clone(),
                    m.fs_type.as_slice(),
                    m.mount_rw,
                    m.super_rw,
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                (b"/dev".to_vec(), b"tmpfs".as_slice(), true, false),
                (b"/dev/null".to_vec(), b"devtmpfs", false, true),
                (b"/a b".to_vec(), b"ext4", false, true),
                (b"/m\xffnt".to_vec(), b"fuse.s\xff", true, true),
            ]
        );
        // glibc's makedev of (1, 3), (136, 0) and (259, 70000).
        assert_eq!(split_dev(0x103), (1, 3));
        assert_eq!(split_dev(0x8800), (136, 0));
        let big = (259u64 & 0xfff) << 8 | (70_000u64 & 0xff) | (70_000u64 & !0xff) << 12;
        assert_eq!(split_dev(big), (259, 70_000));
    }
}

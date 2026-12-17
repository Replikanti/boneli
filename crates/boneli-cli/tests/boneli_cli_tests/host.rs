//! What needs a prepared host.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use boneli_app::{
    ContainerName, ContainerSpec, Evidence, Phase, PodLimits, RootfsRef, Sandbox, SandboxSpec,
    WorkspaceBytes,
};
use boneli_cli::config::EgressBinary;
use boneli_cli::log::Log;
use boneli_cli::work::WorkDir;
use boneli_cli::{cgroup, egress};
use boneli_json::Value;
use boneli_sandbox_linux::{
    DEFAULT_LAYER_DISK_BUDGET, DEFAULT_TOTAL_LAYER_DISK_BUDGET, HostOverrides, LeasedRootfs,
    LinuxSandbox, LinuxSandboxConfig, Rootfs, RootfsError,
};
use boneli_store_fs::FsStore;
use boneli_sys::Parent;
use boneli_workspace::MAGIC;

use crate::support::{
    Cgroup, HANG, Scratch, config, events, install_shim, named_binary, run, text,
};

/// `boneli check` below `scratch`, alone in a cgroup of its own: its
/// events by name in order, after it ended with 0.
fn check(scratch: &Scratch) -> Vec<boneli_json::Object> {
    let file = scratch.file("boneli.toml", config(scratch, "").as_bytes());
    let cgroup = Cgroup::new();
    let out = run(&mut cgroup.command(
        Path::new(env!("CARGO_BIN_EXE_boneli")),
        &["check", "--config", file.to_str().expect("UTF-8")],
    ));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        out.stdout.ends_with(b"for the sandbox adapter linux\n"),
        "{out:?}"
    );
    print!("{stderr}");
    let left = cgroup.children();
    assert_eq!(left.keys().collect::<Vec<_>>(), ["leaf"], "{left:?}");
    events(&out.stderr)
}

#[test]
#[ignore = "host: needs a delegated cgroup and the static shim (CLAUDE.md, \"Host tests (boneli-cli)\")"]
fn check_builds_the_linux_adapter() {
    let scratch = Scratch::new();
    install_shim(&scratch);
    let lines = check(&scratch);
    let names: Vec<_> = lines.iter().map(|l| text(l, "event")).collect();
    assert_eq!(names[0], "sandbox.selected");
    assert_eq!(text(&lines[0], "adapter"), "linux");
    let (disk, overridden): (Vec<_>, Vec<_>) = lines[1..]
        .iter()
        .partition(|l| text(l, "event") == "sandbox.layer_disk");
    for line in &overridden {
        assert_eq!(text(line, "event"), "sandbox.overridden");
        assert!(text(line, "detail").starts_with("allow_"), "{line:?}");
    }
    assert_eq!(disk.len(), 2);
    assert_eq!(text(disk[0], "at"), "start");
    let budget = disk[0].get("bytes").and_then(|b| b.get("budget"));
    assert_eq!(budget, Some(&Value::from(26_843_545_600u64)));
    assert_eq!(scratch.process_dirs(), 0, "its own directory is gone");
    assert!(scratch.path().join("i").is_dir(), "the image store is open");
    assert!(!scratch.path().join("s").exists(), "the run store is not");
}

/// Names the scratch directory when this binary is re-run as the process
/// that is killed.
const HOLDER_VAR: &str = "BONELI_CLI_TEST_HOLDER";

/// The host's `/usr` as a root filesystem, as the adapter's own host tests
/// build theirs.
struct HostUsr(Vec<PathBuf>);

struct Held(Vec<PathBuf>);

impl Rootfs for HostUsr {
    fn lease(&self, _: &RootfsRef) -> Result<Box<dyn LeasedRootfs>, RootfsError> {
        Ok(Box::new(Held(self.0.clone())))
    }
}

impl LeasedRootfs for Held {
    fn layers(&self) -> &[PathBuf] {
        &self.0
    }

    fn pin_descriptors(&self) -> Result<Vec<OwnedFd>, RootfsError> {
        let mut pins = Vec::new();
        for layer in &self.0 {
            pins.push(fs::File::open(layer)?.into());
        }
        Ok(pins)
    }
}

/// Run by `leftover_pod_is_killed_first` as a process of its own: holds a
/// work directory and a pod until it is killed. On its own it does
/// nothing.
#[test]
#[ignore = "host: the process leftover_pod_is_killed_first kills"]
fn holds_a_pod() {
    let Some(scratch) = std::env::var_os(HOLDER_VAR).map(PathBuf::from) else {
        return;
    };
    let own = cgroup::own().expect("the own cgroup");
    cgroup::alone_in(&own, std::process::id()).expect("alone");
    let work = WorkDir::open(&scratch.join("w"), Some(&own), &Log::stderr()).expect("work");
    let sandbox = LinuxSandbox::new(LinuxSandboxConfig {
        parent: Parent::vacate_and_delegate(&own).expect("the parent"),
        root: work.sandbox_root(),
        rootfs: Box::new(HostUsr(vec![PathBuf::from("/usr"), scratch.join("base")])),
        host: HostOverrides {
            allow_module_autoload: true,
            allow_supplementary_groups: true,
            allow_binfmt_interpreters: true,
            allow_yama_ptrace_scope: true,
            ..HostOverrides::default()
        },
        shim: None,
        layer_disk_budget: DEFAULT_LAYER_DISK_BUDGET,
        total_layer_disk_budget: DEFAULT_TOTAL_LAYER_DISK_BUDGET,
    })
    .unwrap_or_else(|e| panic!("new: {e}"));
    sandbox
        .create(&SandboxSpec {
            phase: Phase::Agent,
            containers: vec![ContainerSpec {
                name: ContainerName::parse("app").expect("a name"),
                rootfs: RootfsRef::new(String::from("usr")),
            }],
            workspace: WorkspaceBytes::new(MAGIC.to_vec()),
            dependencies: vec![],
            brokers: vec![],
            limits: PodLimits {
                memory_bytes: 256 << 20,
                processes: 64,
                cpu_millis: 1_000,
                workspace_bytes: 16 << 20,
                workspace_inodes: 1_000,
                tmp_bytes: 16 << 20,
                shm_bytes: 4 << 20,
            },
            user: 1000,
        })
        .unwrap_or_else(|e| panic!("create: {e}"));
    println!("\npod {}", work.path().display());
    loop {
        std::thread::park();
    }
}

/// A process is killed with a pod running: its pod lives on, and the next
/// start ends it before it removes the directory the pod's mounts lie in.
#[test]
#[ignore = "host: needs a delegated cgroup and the static shim (CLAUDE.md, \"Host tests (boneli-cli)\")"]
fn leftover_pod_is_killed_first() {
    let scratch = Scratch::new();
    install_shim(&scratch);
    let base = scratch.path().join("base");
    fs::create_dir_all(base.join("etc")).expect("mkdir");
    symlink(".", base.join("usr")).expect("symlink");

    let cgroup = Cgroup::new();
    let mut holder = cgroup
        .command(
            &std::env::current_exe().expect("current_exe"),
            &["--exact", "host::holds_a_pod", "--ignored", "--nocapture"],
        )
        .env(HOLDER_VAR, scratch.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the holder");
    let dir = BufReader::new(holder.stdout.take().expect("its stdout"))
        .lines()
        .map(|l| l.expect("a line"))
        .find_map(|l| l.strip_prefix("pod ").map(PathBuf::from))
        .expect("the holder has a pod");
    let pid = holder.id();
    holder.kill().expect("kill the holder");
    holder.wait().expect("wait for the holder");
    let pod = |children: BTreeMap<String, bool>| {
        let prefix = format!("boneli-{pid}-");
        children
            .into_iter()
            .find(|(name, _)| name.starts_with(&prefix))
    };
    let (name, populated) = pod(cgroup.children()).expect("the pod's cgroup is left");
    assert!(populated, "{name} still runs");
    assert!(dir.join("sandbox").is_dir());

    let lines = check(&scratch);
    let removed: Vec<_> = lines
        .iter()
        .filter(|l| text(l, "event").starts_with("work."))
        .map(|l| (text(l, "event"), text(l, "path")))
        .collect();
    let dir_text = dir.to_str().expect("UTF-8").to_owned();
    assert_eq!(removed, [(String::from("work.stale_removed"), dir_text)]);
    assert_eq!(pod(cgroup.children()), None);
    assert!(!dir.exists());
}

/// Answers a CONNECT through `socket`: the head the proxy sends.
fn connect(socket: &str, host: &str) -> String {
    let mut stream = UnixStream::connect(socket).expect("connect");
    stream.set_read_timeout(Some(HANG)).expect("a timeout");
    write!(stream, "CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n\r\n").expect("write");
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            other => panic!("{other:?} after {:?}", String::from_utf8_lossy(&head)),
        }
    }
    String::from_utf8(head).expect("UTF-8")
}

/// One allowed and one refused CONNECT through the real proxy: what the
/// evidence store holds is what the proxy wrote, byte for byte. `tee` sits
/// between the proxy and this program and keeps a copy of its own.
#[test]
#[ignore = "network: the boneli-egress binary BONELI_EGRESS_BINARY names dials registry.npmjs.org"]
fn real_egress_log_round_trip() {
    let scratch = Scratch::new();
    let script = format!(
        "#!/bin/sh\nset -eu\nmkfifo '{dir}/fifo'\ntee '{dir}/copy' < '{dir}/fifo' &\n\
         exec '{egress}' \"$@\" > '{dir}/fifo'\n",
        dir = scratch.path().display(),
        egress = named_binary("BONELI_EGRESS_BINARY").display(),
    );
    // Through a child, so that no other test's fork holds a write
    // descriptor to a file that is executed.
    let binary = scratch.path().join("egress");
    let mut writer = Command::new("/bin/sh")
        .args(["-c", "cat > \"$0\" && chmod 755 \"$0\""])
        .arg(&binary)
        .stdin(Stdio::piped())
        .spawn()
        .expect("start the writer");
    let mut stdin = writer.stdin.take().expect("its stdin");
    stdin.write_all(script.as_bytes()).expect("feed the writer");
    drop(stdin);
    assert!(writer.wait().expect("the writer").success());

    let work = WorkDir::open(&scratch.work(), None, &Log::stderr()).expect("work");
    let sessions = egress::process(
        &EgressBinary {
            binary,
            nat64_prefixes: vec![String::from("64:ff9b::/96")],
        },
        &work,
    );
    let store = FsStore::open(&scratch.path().join("s")).expect("the store");
    let hosts = [String::from("registry.npmjs.org:443")];
    let phase = egress::phase(
        &sessions,
        &store,
        &Log::stderr(),
        "prepare",
        &hosts,
        |broker| {
            let socket = &broker.expect("a broker").socket;
            assert!(socket.len() <= boneli_egress_process::MAX_SOCKET_BYTES);
            (connect(socket, &hosts[0]), connect(socket, "z.example:443"))
        },
    )
    .expect("a phase");
    assert_eq!(phase.problem, None);
    assert!(
        phase.value.0.starts_with("HTTP/1.1 200"),
        "{:?}",
        phase.value
    );
    assert!(
        phase.value.1.starts_with("HTTP/1.1 403"),
        "{:?}",
        phase.value
    );
    let stored = store.get(&phase.log.expect("a log")).expect("stored");
    assert_eq!(
        stored,
        fs::read(scratch.path().join("copy")).expect("the copy")
    );
    let log = String::from_utf8(stored).expect("UTF-8");
    print!("{log}");
    for record in ["start ", "allowed ", "open ", "refused "] {
        assert!(
            log.lines().any(|l| l.starts_with(record)),
            "no {record}record"
        );
    }
}

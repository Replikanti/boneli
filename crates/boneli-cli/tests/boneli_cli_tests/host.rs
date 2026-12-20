//! What needs a prepared host.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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
    LinuxSandbox, LinuxSandboxConfig, Rootfs, RootfsError, check_program,
};
use boneli_store_fs::FsStore;
use boneli_sys::Parent;
use boneli_workspace::MAGIC;

use crate::support::{
    Cgroup, HANG, Scratch, config, events, install_shim, named_binary, run, stub_egress, text,
};

/// `boneli check` below `scratch`, alone in a cgroup of its own: its
/// events by name in order, after it ended with 0.
fn check(scratch: &Scratch) -> Vec<boneli_json::Object> {
    stub_egress(scratch);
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
    assert_eq!(names[1], "images.policy");
    assert_eq!(text(&lines[1], "default"), "off");
    let (disk, overridden): (Vec<_>, Vec<_>) = lines[2..]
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
    leftover_pod(true);
}

/// The same while the killed process's parent has not waited for it: its
/// pid is still taken, by a zombie that has no pod.
#[test]
#[ignore = "host: needs a delegated cgroup and the static shim (CLAUDE.md, \"Host tests (boneli-cli)\")"]
fn leftover_pod_of_an_unreaped_process_is_killed() {
    leftover_pod(false);
}

fn leftover_pod(reaped: bool) {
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
    if reaped {
        holder.wait().expect("wait for the holder");
    } else {
        let until = Instant::now() + HANG;
        while !fs::read_to_string(format!("/proc/{pid}/stat"))
            .expect("the zombie's stat")
            .contains(") Z ")
        {
            assert!(Instant::now() < until, "the holder never ended");
            std::thread::sleep(Duration::from_millis(1));
        }
    }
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
    holder.wait().expect("wait for the holder");
}

/// Set when this binary is re-run in a root of its own.
const OWN_ROOT_VAR: &str = "BONELI_CLI_TEST_OWN_ROOT";

/// Runs the test `name` of this binary again with a 1 MiB tmpfs as its
/// root, in a user and mount namespace, so that this user owns every
/// directory there, after the shell commands `mounts` in it. Says whether
/// this is that run; the outer one has checked its result.
pub fn in_own_root(name: &str, mounts: &str) -> bool {
    if std::env::var_os(OWN_ROOT_VAR).is_some() {
        return true;
    }
    let scratch = Scratch::new();
    let script = format!(
        "set -eu; mount -t tmpfs -o size=1m none \"$1\"; cd \"$1\"
        mkdir usr proc; mount --rbind /usr usr; mount --rbind /proc proc
        for l in bin lib lib64; do ln -s usr/$l $l; done
        : > test; mount --bind \"$2\" test
        {mounts}
        exec chroot . /test --exact {name} --ignored --nocapture"
    );
    let run = Command::new("unshare")
        .args(["-Urm", "--", "/bin/sh", "-c", &script, "sh"])
        .arg(scratch.path())
        .arg(std::env::current_exe().expect("current_exe"))
        .env(OWN_ROOT_VAR, "1")
        .output()
        .expect("run unshare");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    // Captured, and checked to have run the test.
    assert!(
        run.status.success() && text.contains("1 passed"),
        "the run in the namespace failed: {}\n{text}",
        run.status
    );
    false
}

/// The check of a start's programs asks the mount for `noexec`.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn a_program_on_a_noexec_mount_is_refused() {
    let mounts = "mkdir no; mount -t tmpfs -o noexec,mode=0755 none no
        : > no/program; chmod 755 no/program; : > program; chmod 755 program";
    if in_own_root("host::a_program_on_a_noexec_mount_is_refused", mounts) {
        check_program(Path::new("/program")).expect("an exec mount");
        let why = check_program(Path::new("/no/program")).expect_err("a noexec mount");
        assert!(why.to_string().contains("noexec"), "{why}");
    }
}

/// The last error of `boneli check` with these two directories, in a root
/// of its own ([`in_own_root`]) that has the program as `/boneli`.
fn check_store(work: &str, store: &str) -> String {
    let file = format!(
        "work = \"{work}\"\n[store]\nroot = \"{store}\"\n[images]\nroot = \"/images\"\n\
         [sandbox.linux]\nshim = \"/shim\"\n[egress]\nbinary = \"/egress\"\n"
    );
    fs::write("/boneli.toml", file).expect("write");
    let out = Command::new("/boneli")
        .args(["check", "--config", "/boneli.toml"])
        // There is no `/dev/null` there.
        .stdin(Stdio::inherit())
        .output()
        .expect("run boneli");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let lines = events(&out.stderr);
    text(lines.last().expect("a line"), "error")
}

/// What only a mount shows of the run store's root: a file system that is
/// read-only, whatever the modes say, and a second name for a directory.
/// The refusals are the configuration's, so nothing needs a sandbox.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn mounts_at_the_store_root_are_seen() {
    let mounts = format!(
        ": > boneli; mount --bind '{}' boneli
        mkdir -p ro rw/a/w again; mount -t tmpfs -o mode=0755 none ro
        mkdir -m 0700 ro/s; mount -o remount,bind,ro ro; mount --bind rw again",
        env!("CARGO_BIN_EXE_boneli")
    );
    if !in_own_root("host::mounts_at_the_store_root_are_seen", &mounts) {
        return;
    }
    for store in ["/ro/s", "/ro/new"] {
        let why = check_store("/work", store);
        assert!(why.starts_with("store.root: /ro"), "{why}");
        assert!(why.contains("Read-only file system"), "{why}");
    }
    // The same on a writable one gets past it.
    let why = check_store("/work", "/rw/s");
    assert!(why.starts_with("egress.binary"), "{why}");

    for (work, store, want) in [
        ("/rw/a/w", "/again/a/w", "be the directory of work"),
        ("/rw/a/new", "/again/a/new", "be the directory of work"),
        ("/rw/a", "/again/a/w/s", "lie inside work"),
        ("/rw/a/w", "/again", "work must not lie inside store.root"),
    ] {
        let why = check_store(work, store);
        assert!(why.contains(want), "{work} {store}: {why}");
    }
}

/// The problems of a configuration with these four directories, `None`
/// when it loads.
fn apart(work: &str, store: &str, images: &str, trust: &str) -> Option<Vec<String>> {
    let text = format!(
        "work = \"{work}\"\n[store]\nroot = \"{store}\"\n[images]\nroot = \"{images}\"\n\
         [sandbox.linux]\nshim = \"/shim\"\n[egress]\nbinary = \"/egress\"\n\
         [trust]\nbase = \"{trust}\"\n"
    );
    boneli_cli::config::parse(text.as_bytes())
        .err()
        .map(|e| e.problems)
}

/// A bind mount of a directory *inside* another configured directory gives
/// it a path no resolving and no ancestor's identity shows (review of
/// #341): the configuration names a directory below `work` that the sweep
/// would take for a dead process's. The mount's line in mountinfo does
/// show it, and so it is refused; a bind of a directory elsewhere is not.
/// The table holds an nsfs bind, whose root `net:[N]` is no path, as
/// `ip netns add` and container runtimes leave: it fails no other mount.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn a_bind_mount_inside_another_directory_is_refused() {
    let mounts = "mkdir -p data/work/p-1-1/x data/work/q data/other mnt/s mnt/t mnt/u mnt/v mnt/w
        mount --bind data/work/p-1-1 mnt/s; mount --bind data/work mnt/t
        mount --bind data/work/q mnt/u; mount --bind data/other mnt/v
        mkdir -p sub/d; mount -t tmpfs none sub/d; mkdir sub/d/w; mount --bind sub/d/w mnt/w
        mkdir -p nest/work/s; mount -t tmpfs none nest/work/s
        mkdir cf; mount -t tmpfs -o casefold none cf; mkdir cf/k; chattr +F cf/k
        mkdir -p cf/k/work/p-1-1
        mkdir -p tb/sigstore tb2; mount --bind data/work/p-1-1 tb/sigstore
        ln -s /data/work/q tb2/github
        : > nsfile; mount --bind /proc/self/ns/net nsfile";
    if !in_own_root(
        "host::a_bind_mount_inside_another_directory_is_refused",
        mounts,
    ) {
        return;
    }
    let also = ", also with symlinks resolved and through bind mounts";
    for (work, store, images, trust, want) in [
        (
            "/data/work",
            "/mnt/s",
            "/i",
            "/t",
            "store.root must not lie inside work",
        ),
        (
            "/data/work",
            "/mnt/s/new/er",
            "/i",
            "/t",
            "store.root must not lie inside work",
        ),
        (
            "/data/work",
            "/s",
            "/mnt/t",
            "/t",
            "images.root must not be the directory of work",
        ),
        (
            "/mnt/s/x",
            "/data/work",
            "/i",
            "/t",
            "work must not lie inside store.root",
        ),
        (
            "/data/work",
            "/s",
            "/i",
            "/mnt/u",
            "trust.base must not lie inside work",
        ),
        (
            "/mnt/u/w",
            "/s",
            "/i",
            "/data/work",
            "work must not lie inside trust.base",
        ),
        // Another file system: its own tmpfs, seen through a bind.
        (
            "/sub/d",
            "/mnt/w",
            "/i",
            "/t",
            "store.root must not lie inside work",
        ),
        // A file system of its own mounted inside `work`: its place is its
        // own root, so only the path and the ancestors' identity show it.
        (
            "/nest/work",
            "/nest/work/s",
            "/i",
            "/t",
            "store.root must not lie inside work",
        ),
        // Two spellings of one directory on a case-folding file system:
        // the identity of what exists tells them, the paths do not.
        (
            "/cf/k/work",
            "/cf/k/WORK/p-1-1",
            "/i",
            "/t",
            "store.root must not lie inside work",
        ),
        (
            "/cf/k/work",
            "/cf/k/WORK",
            "/i",
            "/t",
            "store.root must not be the directory of work",
        ),
        // A trust directory bound or linked into `work` (ADR-095, D5).
        (
            "/data/work",
            "/s",
            "/i",
            "/tb",
            "trust.base/sigstore must not lie inside work",
        ),
        (
            "/data/work",
            "/s",
            "/i",
            "/tb2",
            "trust.base/github must not lie inside work",
        ),
    ] {
        let got = apart(work, store, images, trust);
        assert_eq!(
            got,
            Some(vec![format!("{want}{also}")]),
            "{work} {store} {images} {trust}"
        );
    }
    // A bind of a directory beside them is apart, and so are neighbours.
    assert_eq!(apart("/data/work", "/mnt/v", "/mnt/v2", "/t"), None);
    assert_eq!(apart("/data/work/q2", "/mnt/u2", "/i", "/data/workx"), None);
}

/// A root's `tuf/` or `lock` bound onto a store, a part of one or `work`,
/// none of which has a lock there yet (review of #346): the trust
/// directory itself is apart, so only the places of `tuf/` and `lock`
/// show it. The refresh's `.tmp-` sweep and the remedy would remove the
/// store's files. A `tuf/` of its own file system is apart.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn trust_state_bound_onto_another_directory_is_refused() {
    let mounts = "mkdir -p w s/evidence i
        for t in t1 t2 t3 t4 t5 t6; do mkdir -p $t/sigstore/tuf $t/github; done
        mount --bind s/evidence t1/sigstore/tuf; mount --bind s t2/sigstore/tuf
        mount --bind w t3/sigstore/tuf; mount --bind i t4/sigstore/tuf
        : > s/lock; : > t5/github/lock; mount --bind s/lock t5/github/lock
        mount -t tmpfs none t6/sigstore/tuf";
    if !in_own_root(
        "host::trust_state_bound_onto_another_directory_is_refused",
        mounts,
    ) {
        return;
    }
    let also = ", also with symlinks resolved and through bind mounts";
    for (trust, want) in [
        (
            "/t1",
            "trust.base/sigstore/tuf must not lie inside store.root",
        ),
        (
            "/t2",
            "trust.base/sigstore/tuf must not be the directory of store.root",
        ),
        (
            "/t3",
            "trust.base/sigstore/tuf must not be the directory of work",
        ),
        (
            "/t4",
            "trust.base/sigstore/tuf must not be the directory of images.root",
        ),
        (
            "/t5",
            "trust.base/github/lock must not lie inside store.root",
        ),
    ] {
        let got = apart("/w", "/s", "/i", trust);
        assert_eq!(got, Some(vec![format!("{want}{also}")]), "{trust}");
    }
    assert_eq!(apart("/w", "/s", "/i", "/t6"), None);
}

/// A mount inside `work` named like a process directory (review of #346):
/// the sweep must neither take it for a dead process's directory nor
/// remove what it shows, here the run store, and a mount below a dead
/// directory is not crossed either. Both are kept and logged as
/// `work.stale_kept`; a plain dead directory beside them is removed. A
/// live process's own directory with something mounted onto it is not
/// removed through that mount at the process's end either: the top of a
/// removal is compared with `work`'s mount, not with itself.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn a_mount_in_work_is_not_swept() {
    let mounts = "mkdir -p s/evidence/sha256 o w/p-999999-1 w/p-999999-2/sandbox/x w/p-999999-3/d
        echo precious > s/evidence/sha256/blob; : > s/lock; echo other > o/file
        mkdir o2; echo mounted > o2/file; chmod 700 w; mount --bind s w/p-999999-1; mount --bind o w/p-999999-2/sandbox/x";
    if !in_own_root("host::a_mount_in_work_is_not_swept", mounts) {
        return;
    }
    let lines = Lines::default();
    let work = WorkDir::open(Path::new("/w"), None, &Log::to(lines.clone())).expect("work");
    assert_eq!(
        fs::read("/s/evidence/sha256/blob").expect("the store's blob"),
        b"precious\n"
    );
    assert_eq!(fs::read("/o/file").expect("the other file"), b"other\n");
    assert!(!Path::new("/w/p-999999-3").exists());
    let kept: Vec<String> = events(&lines.bytes())
        .iter()
        .filter(|e| text(e, "event") == "work.stale_kept")
        .map(|e| format!("{} {}", text(e, "path"), text(e, "cause")))
        .collect();
    assert_eq!(kept.len(), 2, "{kept:?}");
    assert!(
        kept[0].starts_with("/w/p-999999-1 another mount is there"),
        "{kept:?}"
    );
    assert!(
        kept[1].starts_with("/w/p-999999-2 remove it: ")
            && kept[1].contains("/w/p-999999-2/sandbox/x")
            && kept[1].contains("another mount is there"),
        "{kept:?}"
    );
    let status = std::process::Command::new("mount")
        .arg("--bind")
        .arg("/o2")
        .arg(work.path())
        .status()
        .expect("run mount");
    assert!(status.success());
    drop(work);
    assert_eq!(
        fs::read("/o2/file").expect("the file mounted onto the own directory"),
        b"mounted\n"
    );
}

/// What a [`Log`] wrote, kept for the test.
#[derive(Clone, Default)]
struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl Lines {
    fn bytes(&self) -> Vec<u8> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl Write for Lines {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `work` on a file system a dead process filled: the start removes that
/// one's directory first and then has room for its own. On one that others
/// filled it fails, and leaves no directory of its own.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn a_full_file_system_is_swept_first() {
    if !in_own_root("host::a_full_file_system_is_swept_first", "") {
        return;
    }
    let fill = |path: &Path| {
        let mut file = fs::File::create(path).expect("create");
        let full = loop {
            if let Err(e) = file.write_all(&[1; 4096]) {
                break e;
            }
        };
        assert_eq!(full.raw_os_error(), Some(28), "ENOSPC: {full}");
    };
    let process_dirs = || -> Vec<PathBuf> {
        fs::read_dir("/w")
            .expect("list")
            .map(|e| e.expect("an entry").path())
            .filter(|p| p.is_dir())
            .collect()
    };
    let open = || WorkDir::open(Path::new("/w"), None, &Log::stderr());

    // A dead process's directory: dropped with the adapter's root there.
    let dead = open().expect("work");
    let dir = dead.path().to_path_buf();
    fs::create_dir(dead.sandbox_root()).expect("mkdir");
    fill(&dead.sandbox_root().join("layer"));
    drop(dead);
    assert_eq!(process_dirs(), [dir.as_path()]);
    let own = open().expect("a start on the full file system");
    // Not its name: within one millisecond the own directory gets the same.
    assert!(!dir.join("sandbox").exists());
    assert_eq!(process_dirs(), [own.path()]);
    drop(own);

    fill(Path::new("/other"));
    for _ in 0..3 {
        open().expect_err("no room");
        assert!(process_dirs().is_empty());
    }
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

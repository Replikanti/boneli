//! What the shim's domain adds (ADR-050, D5), on `boneli_sys::spawn`,
//! which can build what a pod never has: a host file as stdin and a
//! writable bind. Each case runs the same program without the shim first,
//! the positive control, which must succeed.

use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::time::Duration;

use boneli_sys::{
    Cgroup, CpuMax, End, ExitStatus, Hostname, Ids, InsidePath, Limits, Mount, Root, Spec, Stdio,
    spawn,
};

use crate::support::{Scratch, parent, shared, text, until};

fn inside(path: &str) -> InsidePath {
    InsidePath::new(path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// A one-layer root: the mount points, `bin`, `lib`, `lib64` and `sbin`
/// as on the host, the shim at `/shim` and the host's `/usr`, all
/// read-only; `/data` a writable bind of a host directory; a tmpfs
/// `/tmp`, `/proc` and `/dev`.
struct Fixture {
    scratch: Scratch,
    data: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Fixture {
        let scratch = Scratch::new(tag);
        let layer = scratch.path("layer");
        for dir in ["usr", "proc", "dev", "tmp", "data", "etc"] {
            fs::create_dir_all(layer.join(dir)).expect("a mount point");
        }
        fs::write(layer.join("shim"), b"").expect("the shim's mount point");
        if let Ok(cache) = fs::read("/etc/ld.so.cache") {
            fs::write(layer.join("etc/ld.so.cache"), cache).expect("copy ld.so.cache");
        }
        for top in ["bin", "lib", "lib64", "sbin"] {
            let host = Path::new("/").join(top);
            if let Ok(to) = fs::read_link(&host) {
                symlink(to, layer.join(top)).expect("symlink");
            } else if host.is_dir() {
                fs::create_dir(layer.join(top)).expect("a mount point");
            }
        }
        fs::create_dir(scratch.path("staging")).expect("staging");
        let data = scratch.path("data");
        fs::create_dir(&data).expect("data");
        scratch.shim("shim");
        Fixture { scratch, data }
    }

    fn root(&self) -> Root {
        let mut mounts = vec![Mount::Bind {
            source: PathBuf::from("/usr"),
            target: inside("/usr"),
            writable: false,
        }];
        for top in ["bin", "lib", "lib64", "sbin"] {
            let host = Path::new("/").join(top);
            if fs::read_link(&host).is_err() && host.is_dir() {
                mounts.push(Mount::Bind {
                    source: host,
                    target: inside(&format!("/{top}")),
                    writable: false,
                });
            }
        }
        mounts.extend([
            Mount::Bind {
                source: self.scratch.path("shim"),
                target: inside("/shim"),
                writable: false,
            },
            Mount::Bind {
                source: self.data.clone(),
                target: inside("/data"),
                writable: true,
            },
            Mount::Tmpfs {
                target: inside("/tmp"),
                size_bytes: 16 << 20,
                inodes: None,
                mode: 0o1777,
            },
            Mount::Proc {
                target: inside("/proc"),
            },
            Mount::Dev {
                target: inside("/dev"),
                shm_size_bytes: 4 << 20,
            },
        ]);
        Root {
            layers: vec![self.scratch.path("layer")],
            staging: self.scratch.path("staging"),
            mounts,
            hostname: Hostname::new("shim-test").expect("hostname"),
            cwd: InsidePath::root(),
        }
    }

    /// Runs `perl -e script` in the fixture, through the shim when `shim`,
    /// with `stdin`; returns its status and stdout.
    fn run(&self, shim: bool, script: &str, stdin: OwnedFd) -> (ExitStatus, String) {
        let cgroup = Cgroup::create(
            &parent(),
            &format!("bshim-spawned-{}-{}", std::process::id(), unique()),
            &Limits {
                memory_max: 256 << 20,
                memory_swap_max: 0,
                pids_max: 64,
                cpu: CpuMax {
                    quota_us: 100_000,
                    period_us: 100_000,
                },
            },
        )
        .expect("a cgroup");
        let (out_read, out_write) = std::io::pipe().expect("a pipe");
        let (err_read, err_write) = std::io::pipe().expect("a pipe");
        let perl = ["/usr/bin/perl", "-e", script];
        let (program, args): (&str, Vec<&str>) = if shim {
            let mut args = vec!["--"];
            args.extend(perl);
            ("/shim", args)
        } else {
            (perl[0], perl[1..].to_vec())
        };
        let spec = Spec {
            program: PathBuf::from(program),
            args: args.into_iter().map(Into::into).collect(),
            env: vec![("PATH".into(), "/usr/bin:/bin".into())],
            stdio: Stdio {
                stdin,
                stdout: out_write.into(),
                stderr: err_write.into(),
            },
            ids: Ids::new(1000, 1000).expect("ids"),
            root: self.root(),
            cgroup: &cgroup,
            setup_timeout: Duration::from_secs(10),
        };
        let mut child = spawn(&spec).expect("spawn");
        drop(spec);
        let collected = child
            .collect(
                out_read.into(),
                err_read.into(),
                Duration::from_secs(120),
                1 << 20,
                Duration::from_secs(10),
            )
            .expect("collect");
        assert!(
            child.denials().entries().is_empty(),
            "refused calls: {:?}",
            child.denials()
        );
        drop(child);
        until("the cgroup empties", || {
            fs::read_to_string(cgroup.path().join("cgroup.procs")).is_ok_and(|p| p.is_empty())
        });
        cgroup.destroy().expect("destroy the cgroup");
        let End::Exited(status) = collected.end else {
            panic!("{:?}: {}", collected.end, text(&collected.stderr));
        };
        assert!(
            collected.stderr.is_empty(),
            "stderr: {}",
            text(&collected.stderr)
        );
        (status, text(&collected.stdout))
    }
}

fn unique() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    N.fetch_add(1, Ordering::Relaxed)
}

/// Opens `path` through stdin's magic link for reading, then for reading
/// and writing (and writes `changed` there), and prints the errno of each.
const REOPEN: &str = r#"
if (open(my $r, "<", "/proc/self/fd/0")) { print "read=ok\n" } else { print "read=", $!+0, "\n" }
if (open(my $w, "+<", "/proc/self/fd/0")) { print $w "changed"; close $w; print "write=ok\n" } else { print "write=", $!+0, "\n" }
"#;

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn a_read_only_descriptor_cannot_be_reopened() {
    let _runs = shared();
    let fixture = Fixture::new("reopen");
    let file = fixture.scratch.path("handed-in");
    let stdin = || -> OwnedFd {
        fs::write(&file, "original").expect("the host file");
        fs::File::open(&file).expect("open read-only").into()
    };
    // Without the shim ADR-047's domain handles no read or write, so the
    // read-only descriptor reopens writable and the host file changes.
    let (status, out) = fixture.run(false, REOPEN, stdin());
    assert_eq!(status, ExitStatus::Exited(0));
    assert_eq!(out, "read=ok\nwrite=ok\n");
    assert_eq!(
        fs::read_to_string(&file).expect("read"),
        "changedl",
        "{out}"
    );
    // Under the shim no rule covers the host file's path: EACCES both ways.
    let (status, out) = fixture.run(true, REOPEN, stdin());
    assert_eq!(status, ExitStatus::Exited(0));
    assert_eq!(out, "read=13\nwrite=13\n");
    assert_eq!(fs::read_to_string(&file).expect("read"), "original");
}

/// Creates a file in each place and prints the errno or `ok`.
const WRITES: &str = r#"
for my $p ("/data/f", "/tmp/f", "/dev/shm/f") {
  if (open(my $f, ">", $p)) { print "$p=ok\n" } else { print "$p=", $!+0, "\n" }
}
"#;

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock"]
fn writes_outside_the_pods_tmpfs_are_refused() {
    let _runs = shared();
    let fixture = Fixture::new("writes");
    let null = || -> OwnedFd { fs::File::open("/dev/null").expect("/dev/null").into() };
    let (status, out) = fixture.run(false, WRITES, null());
    assert_eq!(status, ExitStatus::Exited(0));
    assert_eq!(out, "/data/f=ok\n/tmp/f=ok\n/dev/shm/f=ok\n");
    fs::remove_file(fixture.data.join("f")).expect("the control's file");
    let (status, out) = fixture.run(true, WRITES, null());
    assert_eq!(status, ExitStatus::Exited(0));
    assert_eq!(out, "/data/f=13\n/tmp/f=ok\n/dev/shm/f=ok\n");
    assert!(!fixture.data.join("f").exists());
}

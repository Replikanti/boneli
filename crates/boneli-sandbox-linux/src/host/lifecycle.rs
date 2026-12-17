//! Creating and ending pods: what is left behind, what runs in parallel and
//! what a `destroy` waits for (ADR-042, D3 to D8).

use super::*;
use crate::Overridden;
use crate::faults::Fault;
use crate::preflight::Sources;
use boneli_app::{Broker, BrokerName};
use boneli_sys::leaked_cgroups;
use std::collections::BTreeSet;
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// A bound between "at once" and the wall limit of the commands these tests
/// cut off: what is reached before it did not wait for the limit.
const SOON: Duration = Duration::from_millis(WALL_MS / 2);

/// A command that runs until it is killed, or to a wall limit past every
/// bound here.
fn sleeper() -> Command {
    command("/usr/bin/sleep", &["1000"])
}

/// What this process holds of the pods: its descriptors, its threads, its
/// cgroups below the test's parent, the pod directories and the leases.
#[derive(Debug, PartialEq, Eq)]
struct Held {
    descriptors: usize,
    threads: usize,
    cgroups: BTreeSet<String>,
    pod_dirs: usize,
    leases: usize,
}

fn entries(dir: &str) -> usize {
    fs::read_dir(dir).expect("list").count()
}

/// The threads of this process, from the `Threads:` line of its status:
/// the kernel's own count, where a listing of `/proc/self/task` misses a
/// live thread when an older one ends during it (#342).
fn thread_count() -> usize {
    let status = fs::read_to_string("/proc/self/status").expect("read the status");
    let count = status.lines().find_map(|l| l.strip_prefix("Threads:"));
    count
        .and_then(|n| n.trim().parse().ok())
        .expect("a Threads line")
}

impl Held {
    fn now(host: &Host) -> Held {
        // Another process's pods come and go meanwhile.
        let own = format!("boneli-{}-", std::process::id());
        let parent = parent();
        let cgroups = fs::read_dir(parent.path())
            .expect("list the parent")
            .map(|e| {
                let name = e.expect("an entry").file_name();
                name.to_string_lossy().into_owned()
            })
            .filter(|name| name.starts_with(&own))
            .collect();
        drop(parent);
        Held {
            descriptors: entries("/proc/self/fd"),
            threads: thread_count(),
            cgroups,
            pod_dirs: host.pod_dirs(),
            leases: leases(&host.leases).live,
        }
    }
}

/// What `host` holds, once it is `expected`, or after 10 s, for the caller to
/// assert: a thread that was joined stays in `/proc/self/task` until the
/// kernel has released it, shortly after the join returned.
fn held_soon(host: &Host, expected: impl Fn(&Held) -> bool) -> Held {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let now = Held::now(host);
        if expected(&now) || Instant::now() >= deadline {
            return now;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// `host` holds what it did `before`, or does shortly.
fn assert_back(host: &Host, before: &Held, after: &str) {
    assert_eq!(
        held_soon(host, |now| now == before),
        *before,
        "after {after}"
    );
}

/// D10's formula: n containers and s services hold 8 + 3n + 4s descriptors
/// and 1 + s threads at rest, a running exec 6 descriptors (two of them the
/// read ends of its output) and a thread more; a destroy gives all back.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn runner_resources_are_accounted() {
    if !isolated("host::lifecycle::runner_resources_are_accounted") {
        return;
    }
    let host = Host::new("resources");
    let before = Held::now(&host);
    let id = host.pod(&two());
    let at_rest = held_soon(&host, |now| now.threads == before.threads + 1);
    assert_eq!(at_rest.cgroups.len(), before.cgroups.len() + 1);
    assert_eq!(at_rest.descriptors, before.descriptors + 8 + 3 * 2);
    assert_eq!(at_rest.threads, before.threads + 1);
    assert_eq!((at_rest.pod_dirs, at_rest.leases), (1, 2));
    host.adapter.start(&id, &sleeper()).expect("start");
    let served = held_soon(&host, |now| now.threads == at_rest.threads + 1);
    assert_eq!(served.descriptors, at_rest.descriptors + 4);
    assert_eq!(served.threads, at_rest.threads + 1);
    std::thread::scope(|s| {
        let exec = s.spawn(|| host.adapter.exec(&id, &sleeper(), &limits()));
        until("the exec runs", || {
            let now = Held::now(&host);
            // The scoped thread itself is one more.
            now.descriptors == served.descriptors + 6 && now.threads == served.threads + 2
        });
        assert_eq!(host.adapter.destroy(&id), Ok(()));
        detail(exec.join().expect("no panic"));
    });
    assert_back(&host, &before, "the destroy");
}

/// A failure anywhere in a `create` leaves the cgroup parent, the pod
/// directory, the descriptors, the threads and the leases as before.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn partial_create_cleans_up() {
    if !isolated("host::lifecycle::partial_create_cleans_up") {
        return;
    }
    let host = Host::with_images("partial", |scratch, mut images| {
        // A layer that is a file: it resolves, and the kernel refuses it.
        fs::write(scratch.path("file"), "").expect("write");
        let mut layers = images["rootfs-1"].clone();
        layers.push(scratch.path("file"));
        images.insert(String::from("unmountable"), layers);
        images
    });
    let second = |rootfs: &str| SandboxSpec {
        containers: vec![container("app", "rootfs-1"), container("db", rootfs)],
        ..spec()
    };
    let mut full = two();
    full.limits.workspace_bytes = 1 << 20;
    full.workspace = workspace(&[("a", &vec![b'a'; 2 << 20])]);
    let brokered = SandboxSpec {
        brokers: vec![Broker {
            name: BrokerName::parse("sql").expect("a valid name"),
            socket: String::from("/dev/null"),
        }],
        ..two()
    };
    let cases = [
        ("the lease of the second", second("unknown"), "lease"),
        ("the mounts of the second", second("unmountable"), "\"db\""),
        ("the copy-in", full, "copy-in"),
        ("a broker that is no socket", brokered, "not a Unix socket"),
        ("the last resume", two(), "\"db\""),
    ];
    // The test's own thread and the main one.
    let before = held_soon(&host, |now| now.threads == 2);
    assert_eq!(before.threads, 2);
    // A pod that comes and goes leaves nothing either.
    let id = host.pod(&two());
    host.adapter.destroy(&id).expect("destroy");
    assert_back(&host, &before, "a pod");
    for (what, spec, named) in cases {
        if what == "the last resume" {
            host.adapter.faults.inject(Fault::LastResume);
        }
        let why = detail(host.adapter.create(&spec));
        assert!(why.contains(named), "{what}: {why}");
        assert!(!why.contains("cleanup"), "{what}: {why}");
        assert_back(&host, &before, what);
        host.adapter.faults.clear();
    }
    assert_eq!(leaked_cgroups(), Vec::<PathBuf>::new());
    host.pod(&two());
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn failed_create_leaves_nothing() {
    if !isolated("host::lifecycle::failed_create_leaves_nothing") {
        return;
    }
    let host = Host::new("failed-create");
    let id = host.pod(&SandboxSpec {
        phase: Phase::Prepare,
        ..spec()
    });
    host.sh(&id, "mkdir d && printf x > d/f");
    let layer = host.adapter.seal(&id, &[path("d")]).expect("seal");
    host.adapter.destroy(&id).expect("destroy");
    let before = held_soon(&host, |now| now.threads == 2);
    assert_eq!(before.threads, 2, "the test's own thread and the main one");
    let layers = host.layer_dirs();
    // Too little memory for an anchor: the kernel kills it in its setup,
    // after the dependency was counted.
    let mut spec = SandboxSpec {
        dependencies: vec![layer.clone()],
        ..two()
    };
    spec.limits = PodLimits {
        memory_bytes: 64 << 10,
        workspace_bytes: 4 << 10,
        tmp_bytes: 4 << 10,
        shm_bytes: 4 << 10,
        ..pod_limits()
    };
    let why = detail(host.adapter.create(&spec));
    assert!(!why.trim().is_empty());
    assert_back(&host, &before, "an anchor that was killed");
    assert_eq!(host.layer_dirs(), layers);
    // A pod that fails its first check, all its pieces in place.
    host.adapter.faults.inject(Fault::KeeperFailsInCreate);
    let why = detail(host.adapter.create(&SandboxSpec {
        dependencies: vec![layer.clone()],
        ..two()
    }));
    assert!(why.contains("statistics keeper"), "{why}");
    host.adapter.faults.clear();
    assert_back(&host, &before, "a first check that hit");
    // The layer does not count as mounted.
    host.adapter.release(&layer).expect("release");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn pins_live_until_destroy_returns() {
    let _runs = shared();
    let host = Host::new("pins");
    let id = host.pod(&two());
    let anchors = host.anchors(&id);
    assert_eq!(anchors.len(), 2);
    for pid in &anchors {
        // Each anchor holds its own pins, one per layer.
        let held = fs::read_dir(format!("/proc/{pid}/fd")).expect("its fds");
        assert_eq!(held.count(), 3);
    }
    leases(&host.leases).watched = anchors;
    assert_eq!(leases(&host.leases).live, 2);
    host.adapter.destroy(&id).expect("destroy");
    let seen = leases(&host.leases);
    assert_eq!(seen.live, 0);
    // No lease was dropped while a process of the pod, which has the layers
    // mounted, was there.
    assert_eq!(seen.alive_at_drop, [Vec::<i32>::new(), Vec::new()]);
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn drop_destroys_live_pods() {
    let _runs = shared();
    let host = Host::new("drop");
    let ids = [host.pod(&two()), host.pod(&spec())];
    host.adapter.start(&ids[0], &sleeper()).expect("start");
    let cgroups: Vec<PathBuf> = ids.iter().map(|id| host.cgroup(id)).collect();
    let Host {
        adapter,
        leases: shared,
        scratch,
        ..
    } = host;
    assert!(cgroups.iter().all(|c| c.exists()));
    drop(adapter);
    assert!(!cgroups.iter().any(|c| c.exists()));
    assert_eq!(leases(&shared).live, 0);
    assert!(!scratch.path("root").exists(), "the root is gone");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn parallel_creates_get_distinct_pods() {
    let _runs = shared();
    let host = Host::new("parallel");
    let ids: Vec<SandboxId> = std::thread::scope(|s| {
        let threads: Vec<_> = (0..4)
            .map(|k| {
                let host = &host;
                s.spawn(move || {
                    let id = host.pod(&spec());
                    host.sh(&id, &format!("printf {k} > f"));
                    id
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|t| t.join().expect("no panic"))
            .collect()
    });
    assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), 4);
    for (k, id) in ids.iter().enumerate() {
        let content = host.adapter.copy_out(id, &path("f"));
        assert_eq!(content, Ok(k.to_string().into_bytes()));
    }
    let cgroups: BTreeSet<PathBuf> = ids.iter().map(|id| host.cgroup(id)).collect();
    assert_eq!(cgroups.len(), 4);
}

/// Runs `sleeper` in `id` on a thread of its own, and `then` once it runs;
/// returns what the exec gave. Where `then` does not end it, it is ended
/// afterwards by destroying the sandbox.
fn while_running<T>(
    host: &Host,
    id: &SandboxId,
    then: impl FnOnce() -> T,
) -> (Result<ExecResult, SandboxError>, T) {
    let rest = host.tasks(id);
    std::thread::scope(|s| {
        let exec = s.spawn(|| host.adapter.exec(id, &sleeper(), &limits()));
        until("the exec runs", || host.tasks(id) > rest);
        let got = then();
        // Already destroyed where `then` did it.
        let _ = host.adapter.destroy(id);
        (exec.join().expect("no panic"), got)
    })
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn pods_run_in_parallel() {
    let _runs = shared();
    let host = Host::new("in-parallel");
    let a = host.pod(&spec());
    let b = host.pod(&spec());
    let started = Instant::now();
    let (_, ()) = while_running(&host, &a, || {
        host.sh(&b, "printf x > f");
        host.adapter.export(&b).expect("export");
        let c = host.pod(&spec());
        host.adapter.destroy(&c).expect("destroy");
    });
    assert!(started.elapsed() < SOON, "they waited for the other pod");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn destroy_ends_a_running_exec() {
    let _runs = shared();
    let host = Host::new("destroy-exec");
    let id = host.pod(&two());
    let started = Instant::now();
    let (exec, both) = while_running(&host, &id, || {
        // Two at once: one ends it, the other finds no sandbox.
        std::thread::scope(|s| {
            let other = s.spawn(|| host.adapter.destroy(&id));
            let one = host.adapter.destroy(&id);
            [one, other.join().expect("no panic")]
        })
    });
    assert!(started.elapsed() < SOON, "the destroy waited for the exec");
    let why = detail(exec);
    assert!(why.contains("destroyed while"), "{why}");
    let ok = both.iter().filter(|r| r.is_ok()).count();
    let unknown = both
        .iter()
        .filter(|r| **r == Err(SandboxError::UnknownSandbox))
        .count();
    assert_eq!((ok, unknown), (1, 1), "{both:?}");
    assert_eq!(host.pod_dirs(), 0);
    assert_eq!(leases(&host.leases).live, 0);
}

/// A `destroy` whose kill came too early for a program that was being placed
/// in the cgroup: the exec does not run it to its wall limit, and the
/// teardown kills it.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn destroy_during_a_setup_ends_the_exec() {
    let _runs = shared();
    let host = Host::new("destroy-setup");
    let id = host.pod(&spec());
    host.adapter.faults.inject(Fault::DestroyBegins);
    let started = Instant::now();
    let why = detail(host.adapter.exec(&id, &sleeper(), &limits()));
    assert!(started.elapsed() < SOON, "the program ran on");
    assert!(why.contains("destroyed while"), "{why}");
    host.adapter.faults.clear();
    // Whatever comes between it and the destroy finds no sandbox.
    assert_eq!(
        host.adapter.exec(&id, &sh(":"), &limits()),
        Err(SandboxError::UnknownSandbox)
    );
    let cgroup = host.cgroup(&id);
    assert_eq!(host.adapter.destroy(&id), Ok(()));
    assert!(!cgroup.exists());
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn service_refusals_answer_during_an_exec() {
    let _runs = shared();
    let host = Host::new("records");
    let id = host.pod(&spec());
    let service = sh("unshare -U /bin/true 2>/dev/null; : > /tmp/done; exec sleep 1000");
    host.adapter.start(&id, &service).expect("start");
    host.sh(&id, "until [ -e /tmp/done ]; do sleep 0.02; done");
    let (_, records) = while_running(&host, &id, || {
        std::thread::scope(|s| {
            let (send, recv) = mpsc::channel();
            let (host, id) = (&host, &id);
            s.spawn(move || send.send(host.adapter.service_refusals(id)));
            let got = recv.recv_timeout(SOON);
            if got.is_err() {
                // Let the thread end before the test fails.
                let _ = host.adapter.destroy(id);
            }
            got
        })
    });
    let records = records
        .expect("the records answer while a command runs")
        .expect("records");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].refusals.entries.len(), 1);
}

/// A pod whose cgroup cannot be removed when it is destroyed, kept by a child
/// cgroup as only the host can make one, and the layer it mounts.
fn leftover(host: &Host) -> (PathBuf, boneli_app::LayerRef) {
    let prepare = host.pod(&SandboxSpec {
        phase: Phase::Prepare,
        ..spec()
    });
    host.sh(&prepare, "mkdir d && printf x > d/f");
    let layer = host.adapter.seal(&prepare, &[path("d")]).expect("seal");
    host.adapter.destroy(&prepare).expect("destroy");
    let id = host.pod(&SandboxSpec {
        dependencies: vec![layer.clone()],
        ..spec()
    });
    host.adapter.start(&id, &sleeper()).expect("start");
    let cgroup = host.cgroup(&id);
    for file in ["cgroup.max.depth", "cgroup.max.descendants"] {
        fs::write(cgroup.join(file), "1").expect("allow a child");
    }
    fs::create_dir(cgroup.join("child")).expect("a child cgroup");
    let why = detail(host.adapter.destroy(&id));
    assert!(
        why.contains(cgroup.to_str().expect("UTF-8")),
        "the cgroup is named: {why}"
    );
    assert_eq!(host.adapter.destroy(&id), Err(SandboxError::UnknownSandbox));
    assert_eq!(leaked_cgroups(), std::slice::from_ref(&cgroup));
    (cgroup, layer)
}

/// What a pod that could not be ended may have mounted stays, and goes with
/// the next operation that finds its cgroup removable: a host that is slow to
/// let a task die leaks nothing for good.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn a_pod_slow_to_end_is_ended_later() {
    for (test, ends_it) in ["create", "destroy", "release"].iter().zip(0..) {
        let name = "host::lifecycle::a_pod_slow_to_end_is_ended_later";
        if !isolated_as(name, test) {
            continue;
        }
        let host = Host::new("slow");
        let before = Held::now(&host);
        let live = host.pod(&spec());
        let (cgroup, layer) = leftover(&host);
        let kept = || {
            (
                leases(&host.leases).live,
                host.pod_dirs(),
                host.layer_dirs(),
            )
        };
        // Every operation that tries fails to, and keeps all of it.
        detail(host.adapter.release(&layer));
        let other = host.pod(&spec());
        host.adapter.destroy(&other).expect("destroy");
        assert_eq!(kept(), (2, 2, 1), "the lease, the directory, the layer");
        fs::remove_dir(cgroup.join("child")).expect("remove the child");
        // The operation itself ends it, before the next one could.
        match ends_it {
            0 => {
                let id = host.pod(&spec());
                assert!(!cgroup.exists(), "a create ends it");
                host.adapter.destroy(&id).expect("destroy");
            }
            1 => {
                host.adapter.destroy(&live).expect("destroy");
                assert!(!cgroup.exists(), "a destroy ends it");
            }
            _ => {}
        }
        // A release ends it, and then finds the layer free.
        host.adapter.release(&layer).expect("release");
        assert!(!cgroup.exists());
        let _ = host.adapter.destroy(&live);
        assert_eq!(kept(), (0, 0, 0));
        assert_eq!(
            leaked_cgroups(),
            Vec::<PathBuf>::new(),
            "it is no leak any more"
        );
        assert_back(&host, &before, "the pod that was left");
    }
}

/// A drop waits for a pod that was left, and past its bound leaves it and the
/// root as they are.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn a_drop_ends_a_pod_that_was_left() {
    let name = "host::lifecycle::a_drop_ends_a_pod_that_was_left";
    if isolated_as(name, "ends") {
        let host = Host::new("drop-ends");
        let (cgroup, _) = leftover(&host);
        let child = cgroup.join("child");
        let Host {
            adapter,
            scratch,
            leases: shared,
            ..
        } = host;
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(300));
                fs::remove_dir(&child).expect("remove the child");
            });
            drop(adapter);
        });
        assert!(!cgroup.exists());
        assert!(!scratch.path("root").exists(), "the root is gone");
        assert_eq!(leases(&shared).live, 0);
    }
    if isolated_as(name, "leaves") {
        let host = Host::new("drop-leaves");
        let (cgroup, _) = leftover(&host);
        host.adapter.faults.inject(Fault::ZeroLeftoverBound);
        let Host {
            adapter,
            scratch,
            leases: shared,
            ..
        } = host;
        drop(adapter);
        assert!(scratch.path("root/pods").exists(), "the root stays");
        assert_eq!(leases(&shared).live, 1, "the lease is kept");
        fs::remove_dir(cgroup.join("child")).expect("remove the child");
        fs::remove_dir(&cgroup).expect("remove the cgroup");
    }
}

/// A read of the records that lost the race with a `destroy` finds no
/// sandbox; an empty list would say that no service was refused anything.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn records_of_a_destroyed_pod_are_unknown() {
    let _runs = shared();
    let host = Host::new("records-race");
    let id = host.pod(&spec());
    host.adapter.start(&id, &sleeper()).expect("start");
    // As the reader holds it that was between the map and the list.
    let pod = host.adapter.pod(&id).expect("a live pod");
    assert_eq!(pod.service_refusals().map(|r| r.len()), Ok(1));
    host.adapter.destroy(&id).expect("destroy");
    assert_eq!(pod.service_refusals(), Err(SandboxError::UnknownSandbox));
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn runner_swap_is_off() {
    let _runs = shared();
    let file = own_cgroup().join("memory.swap.max");
    let host = Host::new("swap");
    assert_eq!(fs::read_to_string(&file).expect("read").trim(), "0");
    let swap = host
        .adapter
        .overridden()
        .into_iter()
        .filter(|o| matches!(o, Overridden::RunnerSwap { .. }))
        .count();
    assert_eq!(swap, 0);
    // The pod's too.
    let id = host.pod(&spec());
    assert_eq!(host.cgroup_file(&id, "memory.swap.max").trim(), "0");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn runner_swap_refused_without_override() {
    let _runs = shared();
    let scratch = Scratch::new("swap-refused");
    let with = |allow_runner_swap| {
        let config = LinuxSandboxConfig {
            parent: parent(),
            root: scratch.path("root"),
            rootfs: Box::new(TestRootfs {
                images: BTreeMap::new(),
                leases: SharedLeases::default(),
            }),
            host: HostOverrides {
                allow_runner_swap,
                ..overrides()
            },
            shim: None,
            layer_disk_budget: DEFAULT_LAYER_DISK_BUDGET,
            total_layer_disk_budget: DEFAULT_TOTAL_LAYER_DISK_BUDGET,
        };
        LinuxSandbox::new_in(config, Ok(scratch.path("no-cgroup")), Sources::host())
    };
    let refused = with(false).expect_err("refused").to_string();
    assert!(
        refused.contains("MemorySwapMax=0") && refused.contains("allow_runner_swap"),
        "{refused}"
    );
    assert!(!scratch.path("root").exists(), "nothing was created");
    let adapter = with(true).expect("the override");
    let said: Vec<String> = adapter
        .overridden()
        .iter()
        .filter(|o| matches!(o, Overridden::RunnerSwap { .. }))
        .map(|o| o.to_string())
        .collect();
    assert_eq!(said.len(), 1);
    assert!(said[0].contains("allow_runner_swap"), "{said:?}");
}

/// The pod's limits reach its cgroup, the CPU quota as `cpu_millis` × 100 µs
/// per 100,000 µs.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn pod_limits_reach_the_cgroup() {
    let _runs = shared();
    let host = Host::new("limits");
    let mut spec = spec();
    spec.limits.cpu_millis = 1_500;
    let id = host.pod(&spec);
    let read = |file: &str| host.cgroup_file(&id, file).trim().to_string();
    assert_eq!(read("cpu.max"), "150000 100000");
    assert_eq!(read("memory.max"), (256u64 << 20).to_string());
    assert_eq!(read("pids.max"), "64");
    let size = |target: &str| host.sh(&id, &format!("df -k --output=size {target} | tail -1"));
    assert_eq!(size("/workspace").trim(), "16384");
    assert_eq!(size("/tmp").trim(), "16384");
    assert_eq!(size("/dev/shm").trim(), "4096");
    let inodes = host.sh(&id, "df --output=itotal /workspace | tail -1");
    assert_eq!(inodes.trim(), "1000");
}

/// The modes of the pod's writable file systems and of the directories its
/// read-only root makes mount points of.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn tmpfs_modes_inside() {
    let _runs = shared();
    let host = Host::new("modes");
    for user in [0, 1000] {
        let id = host.pod(&SandboxSpec { user, ..two() });
        let modes = |container: &str, paths: &str| {
            host.sh_in(&id, container, &format!("stat -c %a {paths} | tr '\n' ' '"))
        };
        assert_eq!(modes("app", "/workspace /tmp /dev/shm"), "700 1777 1777 ");
        assert_eq!(modes("db", "/tmp /dev/shm"), "1777 1777 ");
        for container in ["app", "db"] {
            assert_eq!(modes(container, "/ /etc /etc/hosts"), "755 755 644 ");
        }
        // Nothing else is a tmpfs anyone can write to: `/run` is the root's.
        let writable = host.sh(
            &id,
            "while read -r _ at kind options _; do [ $kind = tmpfs ] && case $options in \
             rw*) echo $at;; esac; done < /proc/mounts | sort | tr '\n' ' '",
        );
        assert_eq!(writable, "/dev/shm /tmp /workspace ");
    }
}

/// The shim (ADR-050) is bound read-only at `/run/boneli/shim` in every
/// container and runs there; nothing inside changes the host's file: a
/// scratch copy of `/usr/bin/true` owned by the runner, which a pod's user
/// 1000 is, so only the read-only bind stands between them.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn the_shim_runs_in_every_container() {
    use std::os::unix::fs::MetadataExt;
    let _runs = shared();
    let host = Host::with_shim("shim", |scratch| {
        let shim = scratch.path("shim");
        fs::copy("/usr/bin/true", &shim).expect("copy true");
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).expect("chmod");
        shim
    });
    let shim = host.scratch.path("shim");
    let facts = |m: fs::Metadata| {
        (
            m.mode(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    let before = facts(fs::metadata(&shim).expect("stat"));
    let id = host.pod(&two());
    for container in ["app", "db"] {
        let ran = host.run(
            &id,
            &Command {
                container: name(container),
                ..command(crate::SHIM_PATH, &[])
            },
        );
        assert_eq!(ran.status, ExitStatus::Code(0), "{container}: {ran:?}");
        let refused = host.sh_in(
            &id,
            container,
            "touch /tmp/x; \
             for step in 'printf x > /run/boneli/shim' 'chmod 0777 /run/boneli/shim' \
               'touch /run/boneli/shim' 'mv /tmp/x /run/boneli/shim' 'rm -f /run/boneli/shim' \
               'ln -f /tmp/x /run/boneli/shim'; do \
               if (eval \"$step\") 2>/dev/null; then echo \"done: $step\"; fi; done; \
             stat -c '%a %s' /run/boneli/shim",
        );
        assert_eq!(refused, format!("755 {}\n", before.1), "{container}");
    }
    host.adapter.destroy(&id).expect("destroy");
    assert_eq!(
        facts(fs::metadata(&shim).expect("stat")),
        before,
        "the host's file"
    );
}

/// A disk of this host, as `major:minor`: the first one in `/sys/block`
/// that is neither a loop, RAM nor optical device (a file system on top, such
/// as btrfs, has an anonymous device that `io.max` refuses).
fn a_disk() -> String {
    let mut disks: Vec<String> = fs::read_dir("/sys/block")
        .expect("list /sys/block")
        .map(|e| {
            e.expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|n| {
            !["loop", "ram", "zram", "sr"]
                .iter()
                .any(|p| n.starts_with(p))
        })
        .collect();
    disks.sort();
    let disk = disks.first().expect("a disk in /sys/block");
    fs::read_to_string(format!("/sys/block/{disk}/dev"))
        .expect("its dev")
        .trim()
        .to_string()
}

/// A cgroup tree of one test's own below the run's parent: `<name>` with
/// the controllers for its child, and `<name>/pods`, the parent of that
/// test's pods. No other test opens either, so a limit set on `<name>` holds
/// back no other test. Removed on drop, the limit lifted first.
struct OwnTree {
    top: PathBuf,
    disk: String,
}

impl OwnTree {
    fn new(name: &str) -> OwnTree {
        let top = parent()
            .path()
            .join(format!("{name}-{}", std::process::id()));
        let controllers = "+cpu +io +memory +pids";
        fs::create_dir(&top).expect("a cgroup of the test's own");
        let tree = OwnTree {
            top,
            disk: a_disk(),
        };
        fs::write(tree.top.join("cgroup.subtree_control"), controllers).expect("controllers");
        fs::create_dir(tree.pods()).expect("its pods' parent");
        fs::write(tree.pods().join("cgroup.subtree_control"), controllers).expect("controllers");
        tree
    }

    fn pods(&self) -> PathBuf {
        self.top.join("pods")
    }

    fn limit(&self, rbps: &str) {
        let line = format!("{} rbps={rbps}", self.disk);
        fs::write(self.top.join("io.max"), line).expect("write io.max");
    }
}

impl Drop for OwnTree {
    fn drop(&mut self) {
        let _ = fs::write(self.top.join("io.max"), format!("{} rbps=max", self.disk));
        let _ = fs::remove_dir(self.pods());
        let _ = fs::remove_dir(&self.top);
    }
}

/// A pod is not created under a cgroup with an `io.max` limit, which would
/// let it hold the host's `fsync` (ADR-046): `create` is `Failed` with
/// `boneli-sys`'s remedy, the systemd properties to remove. The limit is set
/// after the adapter opened its parent, on the parent's parent, in a tree no
/// other test uses.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn no_pod_under_an_io_limit() {
    let _runs = shared();
    let tree = OwnTree::new("io-limit");
    let parent = Parent::open(&tree.pods()).expect("open the pods' parent");
    let host = Host::under("io-limit", parent, |_, images| images);
    host.pod(&spec());
    tree.limit("1000000000");
    let why = detail(host.adapter.create(&spec()));
    tree.limit("max");
    assert!(
        why.contains("io.max") && why.contains("IOReadBandwidthMax="),
        "{why}"
    );
    assert_eq!(host.pod_dirs(), 1, "only the first pod's");
    host.pod(&spec());
    drop(host);
}

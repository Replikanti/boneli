//! The pod's storage: the copy-in, the frozen reads, the sealed layers and
//! what `create` refuses about them (ADR-042, D4 to D7).

use super::*;
use crate::faults::Fault;
use boneli_app::{Broker, BrokerName, LayerRef};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::sync::mpsc;

/// A pod of the phase that can be sealed, with this workspace.
fn prepare() -> SandboxSpec {
    SandboxSpec {
        phase: Phase::Prepare,
        ..spec()
    }
}

/// `spec` with these dependencies.
fn with_layers(layers: &[&LayerRef]) -> SandboxSpec {
    SandboxSpec {
        dependencies: layers.iter().map(|l| (*l).clone()).collect(),
        ..spec()
    }
}

fn frozen(host: &Host, id: &SandboxId) -> String {
    host.cgroup_file(id, "cgroup.freeze").trim().to_string()
}

/// A layer with `deps/lib/code` and an executable and a symlink next to it.
fn sealed(host: &Host) -> LayerRef {
    let id = host.pod(&prepare());
    host.sh(
        &id,
        "mkdir -p deps/lib && printf code > deps/lib/code && printf run > deps/run && \
         chmod 755 deps/run && ln -s lib/code deps/link",
    );
    let layer = host
        .adapter
        .seal(&id, &[path("deps")])
        .unwrap_or_else(|e| panic!("seal: {e}"));
    host.adapter.destroy(&id).expect("destroy");
    layer
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn pod_seal_round_trips() {
    let _runs = shared();
    let host = Host::new("seal");
    let layer = sealed(&host);
    assert_eq!(host.layer_dirs(), 1);
    let id = host.pod(&with_layers(&[&layer]));
    let out = host.sh(
        &id,
        "cat deps/lib/code deps/link deps/run && [ -x deps/run ] && [ ! -x deps/lib/code ] && \
         readlink deps/link && ls -A deps",
    );
    assert_eq!(out, "codecoderunlib/code\nlib\nlink\nrun\n");
    // Only the directories' entries, and only in the first container.
    assert_eq!(
        host.adapter.export(&id).expect("export"),
        spec().workspace.as_bytes()
    );
    host.adapter.destroy(&id).expect("destroy");
    host.adapter.release(&layer).expect("release");
    assert_eq!(host.layer_dirs(), 0);
}

/// The bytes of the run's own cgroup that wait to be written: its
/// `file_dirty` and `file_writeback`. The seal's copy is the runner's
/// write, so its page cache is charged here.
fn unwritten() -> u64 {
    let stat = fs::read_to_string(own_cgroup().join("memory.stat")).expect("memory.stat");
    ["file_dirty ", "file_writeback "]
        .iter()
        .map(|key| {
            stat.lines()
                .find_map(|l| l.strip_prefix(key))
                .unwrap_or_else(|| panic!("no {key}line"))
                .parse::<u64>()
                .expect("a number")
        })
        .sum()
}

/// A sealed layer is on disk before any pod can mount it (ADR-046 D6, a
/// requirement on #8): the runner syncs its file system itself, outside
/// every sandbox's cgroup, so that an `fsync` in a pod never commits the
/// layer's nodes in a task under the pod's CPU limit. Without the sync most
/// of the 128 MiB copy is still dirty here when `seal` returns (all of it,
/// 134,332,416 bytes, on the dev host's btrfs, measured), with it none.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn sealed_layers_are_durable() {
    // Alone: no other pod's seal may write in the run's cgroup meanwhile.
    let _runs = exclusive();
    let host = Host::new("durable");
    let mut spec = prepare();
    spec.limits.workspace_bytes = 160 << 20;
    let id = host.pod(&spec);
    host.sh(&id, "mkdir deps && head -c 134217728 /dev/zero > deps/big");
    let layer = host
        .adapter
        .seal(&id, &[path("deps")])
        .unwrap_or_else(|e| panic!("seal: {e}"));
    let left = unwritten();
    report(&format!(
        "sealed_layers_are_durable: {left} bytes of the run's page cache unwritten after a seal of 128 MiB"
    ));
    assert!(left < 16 << 20, "{left} bytes are not on disk yet");
    host.adapter.destroy(&id).expect("destroy");
    let id = host.pod(&with_layers(&[&layer]));
    assert_eq!(
        host.sh(&id, "wc -c < deps/big").trim(),
        (128 << 20).to_string()
    );
    host.adapter.destroy(&id).expect("destroy");
    host.adapter.release(&layer).expect("release");
}

/// The name files are on the device once `create` returns: none is held
/// as delayed allocation (FIEMAP, `boneli_sys::fs::delayed_allocation`),
/// which is how ext4 and btrfs keep data that is only in the page cache.
/// The control, a create with the write-back left out, shows that the same
/// question sees such files. A cgroup's dirty bytes could not tell: on the
/// floor guest's ext4 the write-back itself leaves the journal's metadata
/// dirty (118,784 bytes with it, 49,152 without, run 46815052098).
///
/// The control asks each name file at the moment its write-back is left
/// out (`Faults::skip_write_back`), not after the create: anything else
/// that writes the file system back during the create (a `sync -f` or
/// `syncfs` of another process, the kernel's flusher under the load of a
/// full run) emptied the control's answer after the create before (QA of
/// #187), which said nothing about the adapter. One that still lands in
/// the microseconds between a file's write and its question leaves fewer
/// than 6 files held: that control is inconclusive and made again until
/// [`CONTROL_BUDGET`] is spent, so a question that never sees an unwritten
/// file still fails the test. The main assertion is unchanged: one create,
/// nothing held once it returns.
///
/// `delayed_allocation` is built for tests only: this crate's
/// `[dev-dependencies]` enable `boneli-sys/test-seam` for it (#180).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn name_files_leave_nothing_dirty() {
    let _runs = shared();
    let host = Host::new("names-clean");
    let mut pods = 0;
    let mut inconclusive = Vec::new();
    let start = std::time::Instant::now();
    while let Some(held) = control(&host, &mut pods) {
        inconclusive.push(held);
        assert!(
            start.elapsed() < CONTROL_BUDGET,
            "the control: unwritten files are seen in none of {} creates in \
             {CONTROL_BUDGET:?} (held each time: {inconclusive:?})",
            inconclusive.len()
        );
    }
    if !inconclusive.is_empty() {
        report(&format!(
            "name_files_leave_nothing_dirty: {} inconclusive controls before a conclusive \
             one (held each time: {inconclusive:?})",
            inconclusive.len()
        ));
    }
    let id = host.pod(&two());
    pods += 1;
    assert_eq!(held(&host, pods), Vec::<String>::new());
    host.adapter.destroy(&id).expect("destroy");
}

/// How long [`name_files_leave_nothing_dirty`] makes controls before it
/// fails. A control takes about 0.1 s; without interference the first is
/// conclusive.
const CONTROL_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

/// The name files of pod `n` held as delayed allocation.
fn held(host: &Host, n: u64) -> Vec<String> {
    let pod = host.scratch.path(&format!("root/pods/{n}"));
    let mut held = Vec::new();
    for c in ["c0", "c1"] {
        for file in ["hosts", "hostname", "resolv.conf"] {
            let f = fs::File::open(pod.join(c).join(file)).expect("open a name file");
            if boneli_sys::fs::delayed_allocation(f.as_fd()).expect("fiemap") {
                held.push(format!("{c}/{file}"));
            }
        }
    }
    held
}

/// One control of [`name_files_leave_nothing_dirty`]: a create with the
/// write-back left out. `None` when all 6 name files, and nothing else,
/// were left out and each was held as delayed allocation when it was;
/// else how many were held.
fn control(host: &Host, pods: &mut u64) -> Option<usize> {
    host.adapter.faults.inject(Fault::SkipWriteBack);
    let id = host.pod(&two());
    host.adapter.faults.clear();
    *pods += 1;
    let unwritten = host.adapter.faults.take_unwritten();
    host.adapter.destroy(&id).expect("destroy");
    let pod = host.scratch.path(&format!("root/pods/{pods}"));
    let mut names: Vec<PathBuf> = unwritten.iter().map(|(p, _)| p.clone()).collect();
    names.sort();
    let mut want: Vec<PathBuf> = ["c0", "c1"]
        .iter()
        .flat_map(|c| {
            ["hostname", "hosts", "resolv.conf"]
                .iter()
                .map(|f| pod.join(c).join(f))
                .collect::<Vec<_>>()
        })
        .collect();
    want.sort();
    assert_eq!(names, want, "the files left unwritten");
    let held = unwritten.iter().filter(|(_, held)| *held).count();
    (held != 6).then_some(held)
}

/// The name files are host inodes bound into the pod, so the runner writes
/// them back, with their directories, before a container resumes (ADR-042
/// D7; the class of ADR-046 D6); a failed write-back fails the `create`
/// and leaves nothing.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn name_files_are_written_back() {
    let _runs = shared();
    let host = Host::new("names-synced");
    let id = host.pod(&two());
    let synced = host.adapter.faults.synced_paths();
    let pod = host.scratch.path("root/pods/1");
    let mut want = Vec::new();
    for c in ["c0", "c1"] {
        for file in ["hosts", "hostname", "resolv.conf"] {
            want.push(pod.join(c).join(file));
        }
        want.push(pod.join(c));
    }
    want.push(pod.clone());
    assert_eq!(synced, want);
    host.adapter.destroy(&id).expect("destroy");
    host.adapter.faults.inject(Fault::SyncFails);
    let why = detail(host.adapter.create(&two()));
    host.adapter.faults.clear();
    assert!(
        why.contains("hosts") && why.contains("Input/output error"),
        "{why}"
    );
    assert_eq!(host.pod_dirs(), 0, "nothing was left");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn dependencies_are_read_only() {
    let _runs = shared();
    let host = Host::new("dependencies");
    let layer = sealed(&host);
    for user in [0, 1000] {
        let id = host.pod(&SandboxSpec {
            user,
            ..with_layers(&[&layer])
        });
        // The files are the user's own on the host, so only the mount keeps
        // it from them.
        host.sh(
            &id,
            "[ -O deps/lib/code ] && ! (echo x > deps/lib/code) 2>/dev/null && \
             ! (echo x > deps/new) 2>/dev/null && ! chmod 777 deps/lib/code 2>/dev/null && \
             ! rm -f deps/lib/code 2>/dev/null && ! mv deps moved 2>/dev/null && \
             ! touch deps/run 2>/dev/null && ! umount deps 2>/dev/null && \
             ! mount -o remount,rw deps 2>/dev/null",
        );
        assert_eq!(host.sh(&id, "cat deps/lib/code"), "code");
        host.adapter.destroy(&id).expect("destroy");
    }
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn failed_seal_leaves_no_layer() {
    let _runs = shared();
    let host = Host::new("seal-fails");
    let id = host.pod(&prepare());
    // The second directory cannot be read, after the first was copied.
    host.sh(
        &id,
        "mkdir -p one two && printf x > one/f && printf x > two/f && chmod 000 two/f",
    );
    let why = detail(host.adapter.seal(&id, &[path("one"), path("two")]));
    assert!(why.contains("two/f"), "{why}");
    assert_eq!(host.layer_dirs(), 0, "the partial copy is removed");
    assert_eq!(frozen(&host, &id), "0");
    // The sandbox itself did not fail.
    host.sh(&id, "chmod 644 two/f");
    host.adapter.seal(&id, &[path("two")]).expect("seal");
    assert_eq!(host.layer_dirs(), 1);
    // No path, and the agent's phase, give no layer either.
    detail(host.adapter.seal(&id, &[]));
    let agent = host.pod(&spec());
    host.sh(&agent, "mkdir one && printf x > one/f");
    detail(host.adapter.seal(&agent, &[path("one")]));
    assert_eq!(host.layer_dirs(), 1);
}

/// ADR-057: a seal walks with its own caps, an export with the format's.
/// A Prepare pod's directory of 200,001 empty files, 200,002 nodes with the
/// directory, is past the export's node cap: the export is refused, the
/// seal copies all of it, and a Verify pod mounts the layer.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn seal_beyond_the_export_cap() {
    const FILES: usize = DEFAULT_MAX_NODES + 1;
    let _runs = shared();
    let host = Host::new("seal-cap");
    let mut prepare = prepare();
    // The tmpfs's inodes and dentries are the pod's memory: about 1 KiB a
    // file, with the security label where there is one.
    prepare.limits.memory_bytes = 1 << 30;
    prepare.limits.workspace_inodes = 250_000;
    let id = host.pod(&prepare);
    // Redirections only: no process per file.
    host.sh(
        &id,
        &format!(
            "mkdir deps && i=0 && while [ $i -lt {FILES} ]; do : > deps/$i; i=$((i + 1)); done"
        ),
    );
    let why = detail(host.adapter.export(&id));
    assert!(
        why.contains(&format!("more than {DEFAULT_MAX_NODES} files")),
        "{why}"
    );
    let started = std::time::Instant::now();
    let layer = host
        .adapter
        .seal(&id, &[path("deps")])
        .unwrap_or_else(|e| panic!("seal: {e}"));
    report(&format!(
        "seal_beyond_the_export_cap: {FILES} files sealed in {} ms",
        started.elapsed().as_millis()
    ));
    host.adapter.destroy(&id).expect("destroy");
    let verify = host.pod(&SandboxSpec {
        phase: Phase::Verify,
        ..with_layers(&[&layer])
    });
    assert_eq!(
        host.sh(&verify, "ls -A deps | wc -l").trim(),
        FILES.to_string()
    );
    host.sh(
        &verify,
        &format!("[ -f deps/0 ] && [ -f deps/{} ]", FILES - 1),
    );
    host.adapter.destroy(&verify).expect("destroy");
    host.adapter.release(&layer).expect("release");
    assert_eq!(host.layer_dirs(), 0);
}

/// ADR-057: a `destroy` during a seal does not wait for the walk to end.
/// The walk stops at its next name once the pod is being destroyed, so the
/// copy of 100,000 files ends with `Stopped` as soon as the destroy has
/// killed the pod, the seal fails as any operation a destroy overtakes,
/// and the partial layer is removed and never becomes a layer.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn destroy_stops_a_seal() {
    const FILES: usize = 100_000;
    let _runs = shared();
    let host = Host::new("seal-destroy");
    let mut prepare = prepare();
    // As `seal_beyond_the_export_cap`: about 1 KiB of pod memory a file.
    prepare.limits.memory_bytes = 1 << 30;
    prepare.limits.workspace_inodes = 150_000;
    let id = host.pod(&prepare);
    host.sh(
        &id,
        &format!(
            "mkdir deps && i=0 && while [ $i -lt {FILES} ]; do : > deps/$i; i=$((i + 1)); done"
        ),
    );
    // The first layer's directory, which `reserve` names after its number.
    let partial = host.scratch.path("root/layers/1/deps");
    let (sealed, destroyed) = std::thread::scope(|s| {
        let seal = s.spawn(|| host.adapter.seal(&id, &[path("deps")]));
        until("the seal copies", || {
            fs::read_dir(&partial).is_ok_and(|mut d| d.next().is_some())
        });
        let started = std::time::Instant::now();
        let destroyed = host.adapter.destroy(&id);
        report(&format!(
            "destroy_stops_a_seal: the destroy returned in {} ms",
            started.elapsed().as_millis()
        ));
        (seal.join().expect("no panic"), destroyed)
    });
    assert_eq!(destroyed, Ok(()));
    let why = detail(sealed);
    assert!(why.contains("destroyed while"), "{why}");
    let copies = host.adapter.faults.take_copies();
    assert_eq!(copies.len(), 1, "{copies:?}");
    assert!(
        matches!(
            &copies[0],
            Err(crate::tree::TreeError::Refused {
                problem: crate::tree::Problem::Stopped,
                ..
            })
        ),
        "the walk stopped before its end: {copies:?}"
    );
    assert_eq!(host.layer_dirs(), 0, "no partial layer");
    // The stopped seal's grant is back (ADR-073, D3).
    assert_eq!(host.adapter.layer_disk(), total_disk(0, 0, 0));
    let mounts = with_layers(&[&LayerRef::new(String::from("layer-1"))]);
    let why = detail(host.adapter.create(&mounts));
    assert!(why.contains("unknown or released"), "{why}");
    assert_eq!(host.pod_dirs(), 0);
}

/// std's remover holds a descriptor per level, and the copier admits more
/// levels than the soft descriptor limit (D6).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn release_removes_a_deep_layer() {
    if !isolated_with(
        "host::storage::release_removes_a_deep_layer",
        "ulimit -Sn 64",
    ) {
        return;
    }
    let host = Host::new("deep");
    let mut prepare = prepare();
    prepare.limits.workspace_inodes = 2_000;
    let id = host.pod(&prepare);
    host.sh(
        &id,
        "p=deep/$(printf 'd/%.0s' $(seq 1500)) && mkdir -p $p && printf x > ${p}f",
    );
    let layer = host
        .adapter
        .seal(&id, &[path("deep")])
        .unwrap_or_else(|e| panic!("seal: {e}"));
    host.adapter.destroy(&id).expect("destroy");
    assert_eq!(host.layer_dirs(), 1);
    host.adapter.release(&layer).expect("release");
    assert_eq!(host.layer_dirs(), 0);
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn copy_in_out_of_space_fails() {
    let _runs = shared();
    let host = Host::new("enospc");
    let mut spec = spec();
    spec.limits.workspace_bytes = 1 << 20;
    // It fits the inodes; the bytes do not fit the tmpfs.
    spec.workspace = workspace(&[("a", &vec![b'a'; 2 << 20])]);
    let why = detail(host.adapter.create(&spec));
    assert!(why.contains("copy-in"), "{why}");
    assert_eq!(host.pod_dirs(), 0);
    assert_eq!(leases(&host.leases).live, 0);
    // Exactly the size is admitted: the tmpfs counts data pages only.
    spec.workspace = workspace(&[("a", &vec![b'a'; 1 << 20])]);
    host.pod(&spec);
}

/// What the workload does to its standard descriptors reaches no inode of the
/// host: an exec has pipes for output and the container's `/dev/null` for
/// input, a service that `/dev/null` for all three, whose mount is
/// read-only (ADR-045, D7). The input is opened read-only, so a write to
/// fd 0 fails with EBADF, as from a pipe's read end (ADR-060, D5).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn stdio_reaches_no_host_inode() {
    use std::os::unix::fs::MetadataExt;
    let _runs = shared();
    let host = Host::new("stdio");
    let null = || {
        let m = fs::metadata("/dev/null").expect("stat /dev/null");
        let times = (m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
        (times, m.mode(), m.uid(), m.gid())
    };
    let before = null();
    let id = host.pod(&two());
    // For each descriptor: what it is, whether its times and its mode can be
    // changed through it and through its name in /proc, and whether it opens
    // again for writing. Then the flags of fd 0 from fdinfo and what a write
    // to it gives.
    let script = "require POSIX; my %h = (0 => *STDIN, 1 => *STDOUT, 2 => *STDERR); my @said; \
        for my $n (0 .. 2) { my $p = \"/proc/self/fd/$n\"; my @s = stat($h{$n}); \
        push @said, sprintf('%d %o', $n, $s[2] & 0170000), \
        utime(undef, undef, $h{$n}) ? 'utime' : $!+0, \
        chmod(0666, $h{$n}) ? 'fchmod' : $!+0, \
        utime(undef, undef, $p) ? 'utime' : $!+0, \
        chmod(0666, $p) ? 'chmod' : $!+0, \
        open(my $f, '+<', $p) ? 'open' : $!+0; } \
        open(my $i, '<', '/proc/self/fdinfo/0') or die; \
        my ($fl) = map { /^flags:\\s*([0-7]+)/ ? $1 : () } <$i>; \
        push @said, \"flags:$fl\", defined(POSIX::write(0, 'x', 1)) ? 'wrote' : $!+0; \
        open(my $o, '>', '/tmp/said.new'); print $o \"@said\"; close $o; \
        rename '/tmp/said.new', '/tmp/said';";
    // A character device whose every change is EROFS. Whose mode it is does
    // not matter: the mount is asked first.
    let device = "20000 30 30 30 30 open";
    // fd 0: opened read-only (access mode 0 in the octal flags), and a write
    // to it is EBADF.
    let read_only = |said: &str, words: &[&str]| {
        let flags = words[21].strip_prefix("flags:").expect("a flags word");
        let flags = u32::from_str_radix(flags, 8).expect("octal flags");
        assert_eq!(flags & 3, 0, "fd 0 is read-only: {said}");
        assert_eq!(words[22], "9", "a write to fd 0: {said}");
        assert_eq!(words.len(), 23, "{said}");
    };
    for container in ["app", "db"] {
        let mut service = perl(&format!("{script} sleep 1000;"));
        service.container = name(container);
        host.adapter.start(&id, &service).expect("start");
        let said = host.sh_in(
            &id,
            container,
            "until [ -e /tmp/said ]; do sleep 0.02; done; cat /tmp/said",
        );
        let words: Vec<&str> = said.split(' ').collect();
        assert_eq!(
            words[..21].join(" "),
            format!("0 {device} 1 {device} 2 {device}"),
            "{said}"
        );
        read_only(&said, &words);
        host.sh_in(&id, container, "rm /tmp/said");
        let mut exec = perl(script);
        exec.container = name(container);
        assert_eq!(host.run(&id, &exec).status, ExitStatus::Code(0));
        let said = host.sh_in(&id, container, "cat /tmp/said");
        let words: Vec<&str> = said.split(' ').collect();
        assert_eq!(words[..7].join(" "), format!("0 {device}"), "{said}");
        let kinds: Vec<&str> = words[1..21].iter().copied().step_by(7).collect();
        assert_eq!(
            kinds,
            ["20000", "10000", "10000"],
            "pipes for output: {said}"
        );
        read_only(&said, &words);
    }
    assert_eq!(null(), before, "the host's /dev/null");
}

/// No file that the tmpfs can hold is longer than it; a sparse one reads as
/// zeros of its full size.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn copy_out_is_capped() {
    let _runs = shared();
    let host = Host::new("sparse");
    let id = host.pod(&spec());
    host.sh(
        &id,
        "truncate -s 16777216 whole && truncate -s 16777217 more",
    );
    let whole = host
        .adapter
        .copy_out(&id, &path("whole"))
        .expect("copy_out");
    assert_eq!(whole.len(), 16 << 20);
    let why = detail(host.adapter.copy_out(&id, &path("more")));
    assert!(why.contains("16777216 bytes"), "{why}");
}

/// The copied-in pages are charged to the runner, whose processes wrote
/// them (D4), so the runner, not the pod, must hold them.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn copied_in_bytes_are_not_the_pods() {
    let _runs = shared();
    let host = Host::new("charge");
    let mut spec = spec();
    spec.limits.workspace_bytes = 96 << 20;
    spec.workspace = workspace(&[("big", &vec![b'x'; 64 << 20])]);
    let id = host.pod(&spec);
    let stat = host.cgroup_file(&id, "memory.stat");
    let shmem: u64 = stat
        .lines()
        .find_map(|l| l.strip_prefix("shmem "))
        .expect("a shmem line")
        .parse()
        .expect("a number");
    report(&format!(
        "shmem of a pod with 64 MiB copied in: {shmem} bytes"
    ));
    assert!(shmem < 32 << 20, "{shmem} bytes are the pod's");
    assert_eq!(host.sh(&id, "wc -c < big").trim(), (64 << 20).to_string());
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn workspace_inodes_cover_snapshot() {
    let _runs = shared();
    let host = Host::new("inodes");
    let prepare = host.pod(&prepare());
    host.sh(&prepare, "mkdir node_modules && printf x > node_modules/f");
    let layer = host
        .adapter
        .seal(&prepare, &[path("node_modules")])
        .expect("seal");
    let files: Vec<String> = (0..10).map(|k| format!("f{k}")).collect();
    let files: Vec<(&str, &[u8])> = files.iter().map(|f| (f.as_str(), &b"x"[..])).collect();
    let mut spec = with_layers(&[&layer]);
    spec.workspace = workspace(&files);
    // 10 files, the root and the mount point.
    spec.limits.workspace_inodes = 11;
    let before = leases(&host.leases).taken;
    let why = detail(host.adapter.create(&spec));
    assert!(why.contains("12 inodes"), "{why}");
    assert_eq!(
        leases(&host.leases).taken,
        before,
        "before anything is leased"
    );
    // The kernel counts an inode's security label against the same budget
    // (`shmem_initxattrs`, 1,024 bytes an inode), so where files are
    // labelled, exactly enough fails closed at the copy-in and some more is
    // needed.
    let labelled = Path::new("/sys/fs/selinux/enforce").exists();
    let enough = if labelled { 14 } else { 12 };
    spec.limits.workspace_inodes = 12;
    if labelled {
        let why = detail(host.adapter.create(&spec));
        assert!(why.contains("copy-in"), "{why}");
        spec.limits.workspace_inodes = enough;
    }
    let id = host.pod(&spec);
    assert_eq!(host.sh(&id, "cat node_modules/f"), "x");
    // The tmpfs has no inode left, so the count is the kernel's too.
    host.sh(&id, "! (: > more) 2>/dev/null");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn workspace_metadata_carried() {
    let _runs = shared();
    let host = Host::new("metadata");
    let spec = SandboxSpec {
        workspace: workspace(&[(".git/HEAD", b"ref: refs/heads/x\n"), ("src/lib.rs", b"fn")]),
        ..spec()
    };
    let id = host.pod(&spec);
    assert_eq!(host.sh(&id, "cat .git/HEAD"), "ref: refs/heads/x\n");
    assert_eq!(
        host.adapter.export(&id).expect("export"),
        spec.workspace.as_bytes()
    );
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn odd_workspaces_round_trip() {
    let _runs = shared();
    let host = Host::new("odd");
    // Empty, and emptied.
    let id = host.pod(&spec());
    assert_eq!(host.adapter.export(&id).expect("export"), MAGIC);
    let id = host.pod(&SandboxSpec {
        workspace: workspace(&[("a/b", b"x"), ("c", b"")]),
        ..spec()
    });
    assert_eq!(host.adapter.copy_out(&id, &path("c")), Ok(vec![]));
    host.sh(&id, "rm -rf a c");
    assert_eq!(host.adapter.export(&id).expect("export"), MAGIC);
    // Names git carries and an agent cannot cite (ADR-018), modes, links.
    let entry = |name: &[u8], kind, data: &[u8]| {
        (
            TreePath::parse(name).expect("a valid path"),
            kind,
            data.to_vec(),
        )
    };
    let entries = [
        entry(b" ", Kind::File, b"blank"),
        entry(b"..\\x", Kind::File, b"backslash"),
        entry(b"link", Kind::Symlink, b"/etc/passwd"),
        entry(b"run", Kind::Executable, b"#!/bin/sh\n"),
        entry(b"x/\xff\xfe", Kind::File, b"not UTF-8"),
    ];
    let odd = Workspace::from_sorted(entries, DEFAULT_MAX_NODES)
        .expect("a workspace")
        .encode();
    let id = host.pod(&SandboxSpec {
        workspace: WorkspaceBytes::new(odd.clone()),
        ..spec()
    });
    assert_eq!(host.adapter.export(&id).expect("export"), odd);
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn create_refuses_malformed_workspace() {
    let _runs = shared();
    let host = Host::new("malformed");
    let whole = workspace(&[("a", b"x"), ("b", b"y")]);
    let cut = whole.as_bytes()[..whole.len() - 1].to_vec();
    let mut magic = whole.as_bytes().to_vec();
    magic[0] ^= 1;
    for (what, bytes) in [
        ("nothing", vec![]),
        ("a wrong magic", magic),
        ("a partial last entry", cut),
        ("a partial magic", MAGIC[..MAGIC.len() - 1].to_vec()),
    ] {
        let why = detail(host.adapter.create(&SandboxSpec {
            workspace: WorkspaceBytes::new(bytes),
            ..spec()
        }));
        assert!(why.contains("workspace"), "{what}: {why}");
    }
    assert_eq!(leases(&host.leases).taken, 0, "before anything is leased");
    assert_eq!(host.pod_dirs(), 0);
}

/// Checked before any process starts, not only by the copy-in (m14, m15).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn colliding_dependencies_start_nothing() {
    let _runs = shared();
    let host = Host::new("collide");
    let layer = sealed(&host);
    let other = sealed(&host);
    let before = leases(&host.leases).taken;
    for file in ["deps", "deps/lib/code", "deps/new"] {
        let why = detail(host.adapter.create(&SandboxSpec {
            workspace: workspace(&[(file, b"tracked")]),
            ..with_layers(&[&layer])
        }));
        assert!(why.contains("hide"), "{why}");
    }
    let why = detail(host.adapter.create(&with_layers(&[&layer, &other])));
    assert!(why.contains("overlap"), "{why}");
    assert_eq!(leases(&host.leases).taken, before);
    // None of them counts as mounted.
    host.adapter.release(&layer).expect("release");
    host.adapter.release(&other).expect("release");
    detail(host.adapter.create(&with_layers(&[&layer])));
    assert_eq!(leases(&host.leases).taken, before);
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn broker_must_be_a_socket() {
    let _runs = shared();
    let host = Host::new("broker");
    let socket = host.broker_socket();
    let dir = host.scratch.path("brokers");
    fs::create_dir(&dir).expect("mkdir");
    fs::write(dir.join("file"), "").expect("a file");
    symlink(&socket, dir.join("link")).expect("a symlink to the socket");
    let parent = Path::new(&socket).parent().expect("its directory");
    symlink(parent, dir.join("through")).expect("a symlink to its directory");
    let text = |p: &str| dir.join(p).to_str().expect("UTF-8").to_string();
    let with = |socket: String| SandboxSpec {
        brokers: vec![Broker {
            name: BrokerName::parse("sql").expect("a valid name"),
            socket,
        }],
        ..spec()
    };
    for bad in [
        text("file"),
        text("link"),
        text("through/b.sock"),
        text("missing"),
        dir.to_str().expect("UTF-8").to_string(),
    ] {
        let why = detail(host.adapter.create(&with(bad.clone())));
        assert!(why.contains("broker"), "{bad}: {why}");
    }
    assert_eq!(leases(&host.leases).taken, 0, "before anything is leased");
    let id = host.pod(&with(socket));
    host.sh(&id, "[ -S /run/boneli/sql.sock ]");
    // The second container has no broker.
    let mut two = with(host.broker_socket());
    two.containers.push(container("db", "rootfs-2"));
    let id = host.pod(&two);
    host.sh_in(&id, "db", "! [ -e /run/boneli ]");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn root_layer_cap() {
    let _runs = shared();
    let host = Host::with_images("layers", |scratch, mut images| {
        let mut many = images["rootfs-1"].clone();
        for k in many.len()..163 {
            let dir = scratch.path(&format!("layer-{k}"));
            fs::create_dir(&dir).expect("mkdir");
            fs::write(dir.join(format!("f{k}")), "").expect("write");
            many.push(dir);
        }
        images.insert(String::from("most"), many[..162].to_vec());
        images.insert(String::from("more"), many);
        images.insert(String::from("none"), vec![]);
        images
    });
    let of = |rootfs: &str| SandboxSpec {
        containers: vec![container("app", rootfs)],
        ..spec()
    };
    for rootfs in ["more", "none"] {
        let why = detail(host.adapter.create(&of(rootfs)));
        assert!(why.contains("1 to 162"), "{why}");
    }
    assert_eq!(host.pod_dirs(), 0);
    assert_eq!(leases(&host.leases).live, 0);
    let id = host.pod(&of("most"));
    host.sh(&id, "[ -e /f3 ] && [ -e /f161 ] && ! [ -e /f162 ]");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn layer_paths_are_checked() {
    let _runs = shared();
    let host = Host::with_images("layer-paths", |scratch, mut images| {
        let link = scratch.path("link");
        symlink("image-1", &link).expect("symlink");
        let good = images["rootfs-1"].clone();
        for (name, bad) in [
            ("symlink", link),
            ("relative", PathBuf::from("usr")),
            ("missing", scratch.path("missing")),
            ("dots", scratch.path("base/../base")),
        ] {
            let mut layers = good.clone();
            layers.push(bad);
            images.insert(name.to_string(), layers);
        }
        images
    });
    for rootfs in ["symlink", "relative", "missing", "dots"] {
        let why = detail(host.adapter.create(&SandboxSpec {
            containers: vec![container("app", "rootfs-1"), container("db", rootfs)],
            ..spec()
        }));
        assert!(why.contains("\"db\": layer 3"), "{rootfs}: {why}");
    }
    assert_eq!(host.pod_dirs(), 0);
    assert_eq!(leases(&host.leases).live, 0);
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn reads_thaw_on_success_and_error() {
    let _runs = shared();
    let host = Host::new("thaw");
    let id = host.pod(&prepare());
    host.sh(
        &id,
        "mkdir d && printf x > d/f && mkfifo fifo && printf y > g",
    );
    let thawed = |what: &str| {
        assert_eq!(frozen(&host, &id), "0", "after {what}");
        // And it runs.
        host.sh(&id, ":");
    };
    assert_eq!(host.adapter.copy_out(&id, &path("g")), Ok(b"y".to_vec()));
    thawed("copy_out");
    host.adapter.export(&id).expect("export");
    thawed("export");
    let listed = host
        .adapter
        .export_with_skipped(&id)
        .expect("export_with_skipped");
    assert_eq!(listed.skipped.len(), 1, "the FIFO: {listed:?}");
    thawed("export_with_skipped");
    host.adapter.seal(&id, &[path("d")]).expect("seal");
    thawed("seal");
    assert_eq!(
        host.adapter.copy_out(&id, &path("none")),
        Err(SandboxError::NotFound)
    );
    thawed("copy_out of nothing");
    detail(host.adapter.copy_out(&id, &path("fifo")));
    thawed("copy_out of a FIFO");
    host.sh(&id, "chmod 000 g");
    let why = detail(host.adapter.export(&id));
    assert!(why.contains("\"g\""), "{why}");
    thawed("an export that fails");
    let why = detail(host.adapter.export_with_skipped(&id));
    assert!(why.contains("\"g\""), "{why}");
    thawed("an export_with_skipped that fails");
    detail(host.adapter.seal(&id, &[path("none")]));
    thawed("a seal that fails");
}

/// A pod that cannot be frozen, or of which the runner does not know that
/// it runs again, has failed: what its next command gives would be a
/// verdict about a pod that stands still.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn freeze_timeout_fails_the_read() {
    let _runs = shared();
    let host = Host::new("freeze");
    for (fault, what) in [
        (Fault::ZeroFreezeBound, "freeze"),
        (Fault::ThawFails, "thaw"),
    ] {
        let id = host.pod(&spec());
        host.adapter.faults.inject(fault);
        let why = detail(host.adapter.export(&id));
        assert!(why.contains(what), "{why}");
        host.adapter.faults.clear();
        assert_eq!(frozen(&host, &id), "0", "nothing stays frozen");
        // Sticky, and the sandbox can be destroyed.
        let again = detail(host.adapter.exec(&id, &sh(":"), &limits()));
        assert!(
            again.contains("failed before") && again.contains(what),
            "{again}"
        );
        detail(host.adapter.copy_out(&id, &path("x")));
        detail(host.adapter.start(&id, &sh("sleep 1000")));
        assert_eq!(host.adapter.service_refusals(&id), Ok(vec![]));
        assert_eq!(host.adapter.destroy(&id), Ok(()));
    }
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn export_waits_for_a_running_exec() {
    let _runs = shared();
    let host = Host::new("export-waits");
    let id = host.pod(&spec());
    std::thread::scope(|s| {
        let (started, begun) = mpsc::channel();
        let (host, id) = (&host, &id);
        let exec = s.spawn(move || {
            started.send(()).expect("the main thread waits");
            host.run(id, &sh("printf half > f; sleep 1; printf whole > f"))
        });
        begun.recv().expect("the exec's thread started");
        until("the exec runs", || host.tasks(id) > 1);
        let export = host.adapter.export(id).expect("export");
        assert_eq!(export, workspace(&[("f", b"whole")]).as_bytes());
        assert_eq!(exec.join().expect("no panic").status, ExitStatus::Code(0));
    });
}

/// A file a service rewrites between two contents of one length is exported
/// as exactly one of them: the pod stands still while it is read. The
/// service writes each with one call of 1 MiB, which a freeze does not cut.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn export_is_consistent_while_a_service_writes() {
    let _runs = shared();
    let host = Host::new("consistent");
    let mut spec = spec();
    spec.workspace = workspace(&[("f", &vec![b'a'; 1 << 20])]);
    let id = host.pod(&spec);
    let service = perl(
        "my @c = ('a' x (1<<20), 'b' x (1<<20)); open(my $f, '+<', 'f') or die; my $k = 0; \
         while (1) { sysseek($f, 0, 0); syswrite($f, $c[$k ^= 1]) == 1<<20 or die; }",
    );
    host.adapter.start(&id, &service).expect("start");
    let a = workspace(&[("f", &vec![b'a'; 1 << 20])]);
    let b = workspace(&[("f", &vec![b'b'; 1 << 20])]);
    let mut seen = [0; 2];
    for _ in 0..40 {
        let export = host.adapter.export(&id).expect("export");
        if export == a.as_bytes() {
            seen[0] += 1;
        } else if export == b.as_bytes() {
            seen[1] += 1;
        } else {
            panic!("a mix of both contents");
        }
        let file = host.adapter.copy_out(&id, &path("f")).expect("copy_out");
        assert!(
            file.iter().all(|b| *b == file[0]),
            "copy_out gave a mix of both contents"
        );
    }
    report(&format!("exports of the two contents: {seen:?}"));
}

/// ADR-064: a seal past the layer disk budget fails closed. With a budget
/// of 64 KiB, the seal of a 64 KiB file is refused as over it, no layer
/// directory is left, the pod is thawed and not failed, and a smaller seal
/// of the same pod passes with its charge at most the budget, which
/// `layer_charge` reports until the layer is released.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn seal_over_disk_budget_leaves_no_layer() {
    const BUDGET: u64 = 64 << 10;
    let _runs = shared();
    let host = Host::with_disk("seal-budget", None, BUDGET);
    let id = host.pod(&prepare());
    host.sh(
        &id,
        "mkdir big small && perl -e 'print \"x\" x 65536' > big/f && printf x > small/f",
    );
    let why = detail(host.adapter.seal(&id, &[path("big")]));
    assert!(why.contains("disk budget"), "{why}");
    assert!(why.contains(&format!("more than {BUDGET} bytes")), "{why}");
    assert_eq!(host.layer_dirs(), 0, "the partial copy is removed");
    assert_eq!(frozen(&host, &id), "0");
    // The refused seal had reserved `layer-1`; it never became a layer.
    let refused = LayerRef::new(String::from("layer-1"));
    assert_eq!(host.adapter.layer_charge(&refused), None);
    let layer = host
        .adapter
        .seal(&id, &[path("small")])
        .unwrap_or_else(|e| panic!("seal: {e}"));
    let charge = host.adapter.layer_charge(&layer).expect("a live layer");
    report(&format!(
        "seal_over_disk_budget_leaves_no_layer: a 1-byte file sealed, charged {charge} B of \
         {BUDGET} B"
    ));
    assert!(charge <= BUDGET, "{charge}");
    assert!(charge >= 3 * crate::tree::NODE_METADATA_CHARGE, "{charge}");
    host.adapter.destroy(&id).expect("destroy");
    let why = detail(host.adapter.create(&with_layers(&[&refused])));
    assert!(why.contains("unknown or released"), "{why}");
    host.adapter.release(&layer).expect("release");
    assert_eq!(host.adapter.layer_charge(&layer), None);
    assert_eq!(host.layer_dirs(), 0);
}

/// The default total and what holds it.
fn total_disk(kept: u64, sealing: u64, removing: u64) -> crate::LayerDisk {
    crate::LayerDisk {
        budget: DEFAULT_TOTAL_LAYER_DISK_BUDGET,
        kept,
        sealing,
        removing,
    }
}

/// The total `budget` with only `kept` held.
fn kept(budget: u64, kept: u64) -> crate::LayerDisk {
    crate::LayerDisk {
        budget,
        kept,
        sealing: 0,
        removing: 0,
    }
}

/// The parenthetical of a refusal by the total (ADR-073); the per-layer
/// budget's is "(the layer disk budget)".
const BY_TOTAL: &str = "(the total layer disk budget; this seal was granted";

/// ADR-073 (AC 2 to AC 4 of #232): a total that holds each of two layers
/// alone but not both. Layer A, `a/f` of 400 KiB, is charged at least
/// 434,688 (3 nodes and its blocks with 1/32) and at most 493,824 (ext4's
/// directory blocks and an extent for every block past the first); layer
/// B, `b/f` of 700 KiB, at least 751,488 and at most 849,024. A seals;
/// B is refused by the total and leaves only A's directory; once A is
/// released B seals, and then A is refused; `layer_disk` follows every
/// step.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn total_budget_refuses_the_second_layer() {
    const TOTAL: u64 = 1 << 20;
    let _runs = shared();
    let host = Host::with_total("total-second", DEFAULT_LAYER_DISK_BUDGET, TOTAL);
    let id = host.pod(&prepare());
    host.sh(
        &id,
        "mkdir a b && perl -e 'print \"x\" x 409600' > a/f && \
         perl -e 'print \"x\" x 716800' > b/f",
    );
    let a = host
        .adapter
        .seal(&id, &[path("a")])
        .unwrap_or_else(|e| panic!("seal a: {e}"));
    let a_charge = host.adapter.layer_charge(&a).expect("a live layer");
    assert!((434_688..=493_824).contains(&a_charge), "{a_charge}");
    assert_eq!(host.adapter.layer_disk(), kept(TOTAL, a_charge));
    let why = detail(host.adapter.seal(&id, &[path("b")]));
    assert!(
        why.contains(&format!("{BY_TOTAL} {} bytes of it)", TOTAL - a_charge)),
        "{why}"
    );
    assert!(why.contains(&format!("more than {TOTAL} bytes")), "{why}");
    assert_eq!(host.layer_dirs(), 1, "only A's directory");
    assert_eq!(frozen(&host, &id), "0");
    assert_eq!(host.adapter.layer_disk(), kept(TOTAL, a_charge));
    // Freed room is usable again.
    host.adapter.release(&a).expect("release a");
    assert_eq!(host.layer_dirs(), 0);
    assert_eq!(host.adapter.layer_disk(), kept(TOTAL, 0));
    let b = host
        .adapter
        .seal(&id, &[path("b")])
        .unwrap_or_else(|e| panic!("seal b: {e}"));
    let b_charge = host.adapter.layer_charge(&b).expect("a live layer");
    assert!((751_488..=849_024).contains(&b_charge), "{b_charge}");
    assert!(a_charge + b_charge > TOTAL, "{a_charge} + {b_charge}");
    assert_eq!(host.adapter.layer_disk(), kept(TOTAL, b_charge));
    report(&format!(
        "total_budget_refuses_the_second_layer: A charged {a_charge} B, B {b_charge} B, \
         total {TOTAL} B"
    ));
    // With B kept, A is refused the same way.
    let why = detail(host.adapter.seal(&id, &[path("a")]));
    assert!(
        why.contains(&format!("{BY_TOTAL} {} bytes of it)", TOTAL - b_charge)),
        "{why}"
    );
    assert_eq!(host.layer_dirs(), 1);
    assert_eq!(host.adapter.layer_disk(), kept(TOTAL, b_charge));
    host.adapter.destroy(&id).expect("destroy");
    host.adapter.release(&b).expect("release b");
    assert_eq!(host.adapter.layer_disk(), kept(TOTAL, 0));
}

/// ADR-073 D2: two seals at once share the total by their grants. With
/// 1 MiB per layer and 1.5 MiB in all, seal A (`deps/f` of 1 byte) holds
/// its 1 MiB grant while it waits; seal B of another pod (`deps/f` of
/// 600 KiB, charged at least 633,600) gets the other 512 KiB, is refused
/// by the total and leaves no directory. A then commits and gives back
/// what it did not use, and B seals.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn concurrent_seals_share_the_total() {
    const LAYER: u64 = 1 << 20;
    const TOTAL: u64 = 3 << 19;
    let _runs = shared();
    let host = Host::with_total("total-concurrent", LAYER, TOTAL);
    let first = host.pod(&prepare());
    host.sh(&first, "mkdir deps && printf x > deps/f");
    let second = host.pod(&prepare());
    host.sh(
        &second,
        "mkdir deps && perl -e 'print \"x\" x 614400' > deps/f",
    );
    host.adapter.faults.inject(Fault::NextSealWaits);
    let (a, a_disk) = std::thread::scope(|s| {
        let a = s.spawn(|| host.adapter.seal(&first, &[path("deps")]));
        until("seal A holds its grant", || {
            host.adapter.faults.seal_waiting()
        });
        let held = host.adapter.layer_disk();
        assert_eq!(
            held,
            crate::LayerDisk {
                budget: TOTAL,
                kept: 0,
                sealing: LAYER,
                removing: 0,
            }
        );
        let why = detail(host.adapter.seal(&second, &[path("deps")]));
        assert!(
            why.contains(&format!("{BY_TOTAL} {} bytes of it)", TOTAL - LAYER)),
            "{why}"
        );
        assert_eq!(host.layer_dirs(), 0, "B left nothing, A has not begun");
        assert_eq!(host.adapter.layer_disk(), held, "B's grant is back");
        host.adapter.faults.clear();
        let a = a.join().expect("no panic");
        (a, host.adapter.layer_disk())
    });
    let a = a.unwrap_or_else(|e| panic!("seal a: {e}"));
    let a_charge = host.adapter.layer_charge(&a).expect("a live layer");
    assert!(a_charge < LAYER, "{a_charge}");
    assert_eq!(a_disk, kept(TOTAL, a_charge), "A's unused grant is back");
    let b = host
        .adapter
        .seal(&second, &[path("deps")])
        .unwrap_or_else(|e| panic!("seal b: {e}"));
    let b_charge = host.adapter.layer_charge(&b).expect("a live layer");
    // Past the 512 KiB B was granted while A held its grant.
    assert!(b_charge >= 633_600, "{b_charge}");
    assert_eq!(host.adapter.layer_disk(), kept(TOTAL, a_charge + b_charge));
    for id in [&first, &second] {
        host.adapter.destroy(id).expect("destroy");
    }
    for layer in [&a, &b] {
        host.adapter.release(layer).expect("release");
    }
    assert_eq!(host.layer_dirs(), 0);
}

/// ADR-073 D2: a total of 0 under the default per-layer budget refuses
/// before writing: no copy, no layer directory, no freeze, and no layer
/// number taken. A total of exactly one node is granted: the copy charges
/// the layer directory and refuses the first path's directory by the
/// total. A per-layer budget of 0 with a total of 0 is ADR-064's own
/// refusal, after one copy.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn total_budget_zero_refuses_before_writing() {
    let _runs = shared();
    let cases: [(u64, u64, &str); 3] = [
        (
            DEFAULT_LAYER_DISK_BUDGET,
            0,
            "release a layer first (ADR-073)",
        ),
        (
            DEFAULT_LAYER_DISK_BUDGET,
            crate::tree::NODE_METADATA_CHARGE,
            "(the total layer disk budget; this seal was granted 4096 bytes of it)",
        ),
        (0, 0, "(the layer disk budget)"),
    ];
    for (layer, total, want) in cases {
        let host = Host::with_total("total-zero", layer, total);
        let id = host.pod(&prepare());
        host.sh(&id, "mkdir deps && printf x > deps/f");
        let why = detail(host.adapter.seal(&id, &[path("deps")]));
        assert!(why.contains(want), "{layer} {total}: {why}");
        let copies = host.adapter.faults.take_copies();
        let before_writing = layer > 0 && total == 0;
        assert_eq!(copies.is_empty(), before_writing, "{copies:?}");
        if before_writing {
            assert!(
                why.contains("hold 0 bytes of the 0-byte total layer disk budget"),
                "{why}"
            );
        } else {
            assert_eq!(copies.len(), 1, "{copies:?}");
        }
        assert_eq!(host.layer_dirs(), 0, "{layer} {total}");
        assert_eq!(frozen(&host, &id), "0");
        assert_eq!(host.adapter.layer_disk(), kept(total, 0));
        // A refusal before writing took no layer number: a later grant
        // would be `layer-1` (checked by the ledger's unit tests); here no
        // handle names a layer.
        let why = detail(
            host.adapter
                .create(&with_layers(&[&LayerRef::new(String::from("layer-1"))])),
        );
        assert!(why.contains("unknown or released"), "{why}");
        host.adapter.destroy(&id).expect("destroy");
    }
}

/// ADR-073 D4: a destroy only unmounts. A layer a destroyed pod mounted
/// keeps its charge in the total until `release`.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn destroy_keeps_the_charge_until_release() {
    let _runs = shared();
    let host = Host::new("total-destroy");
    let layer = sealed(&host);
    let charge = host.adapter.layer_charge(&layer).expect("a live layer");
    assert_eq!(host.adapter.layer_disk(), total_disk(charge, 0, 0));
    let id = host.pod(&with_layers(&[&layer]));
    host.sh(&id, "cat deps/lib/code");
    assert_eq!(host.adapter.layer_disk(), total_disk(charge, 0, 0));
    host.adapter.destroy(&id).expect("destroy");
    assert_eq!(host.adapter.layer_disk(), total_disk(charge, 0, 0));
    assert_eq!(host.layer_dirs(), 1);
    host.adapter.release(&layer).expect("release");
    assert_eq!(host.adapter.layer_disk(), total_disk(0, 0, 0));
    assert_eq!(host.layer_dirs(), 0);
}

/// ADR-073 D3 and D4: a release whose removal fails keeps the layer's
/// charge as `removing`, and the adapter tries the removal again. With the
/// layers directory at mode 0500 no layer directory can be unlinked. A
/// (`a/f` of 400 KiB) and B (`b/f` of 700 KiB) do not fit the 1 MiB total
/// together, as in `total_budget_refuses_the_second_layer`: B seals only
/// once the seal itself removed A's directory. B's failed removal is then
/// finished by the next `create`.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn failed_layer_removal_is_retried_by_seal_and_create() {
    const TOTAL: u64 = 1 << 20;
    let _runs = shared();
    let host = Host::with_total("total-retry", DEFAULT_LAYER_DISK_BUDGET, TOTAL);
    let layers = host.root.join("layers");
    let mode = |mode: u32| {
        fs::set_permissions(&layers, fs::Permissions::from_mode(mode)).expect("chmod");
    };
    let id = host.pod(&prepare());
    host.sh(
        &id,
        "mkdir a b && perl -e 'print \"x\" x 409600' > a/f && \
         perl -e 'print \"x\" x 716800' > b/f",
    );
    let a = host
        .adapter
        .seal(&id, &[path("a")])
        .unwrap_or_else(|e| panic!("seal a: {e}"));
    let a_charge = host.adapter.layer_charge(&a).expect("a live layer");
    mode(0o500);
    let why = detail(host.adapter.release(&a));
    assert!(why.contains("remove"), "{why}");
    assert_eq!(
        host.layer_dirs(),
        1,
        "a run as root removes it: this test needs a user"
    );
    assert_eq!(host.adapter.layer_charge(&a), None, "unknown from here on");
    assert_eq!(
        host.adapter.layer_disk(),
        crate::LayerDisk {
            budget: TOTAL,
            kept: 0,
            sealing: 0,
            removing: a_charge,
        }
    );
    mode(0o700);
    // The seal retries A's removal before its grant, so B fits.
    let b = host
        .adapter
        .seal(&id, &[path("b")])
        .unwrap_or_else(|e| panic!("seal b: {e}"));
    let b_charge = host.adapter.layer_charge(&b).expect("a live layer");
    assert!(a_charge + b_charge > TOTAL, "{a_charge} + {b_charge}");
    assert_eq!(host.adapter.layer_disk(), kept(TOTAL, b_charge));
    assert_eq!(host.layer_dirs(), 1, "only B's directory");
    mode(0o500);
    let why = detail(host.adapter.release(&b));
    assert!(why.contains("remove"), "{why}");
    mode(0o700);
    assert_eq!(
        host.adapter.layer_disk(),
        crate::LayerDisk {
            budget: TOTAL,
            kept: 0,
            sealing: 0,
            removing: b_charge,
        }
    );
    // A create retries B's removal.
    let other = host.pod(&prepare());
    assert_eq!(host.adapter.layer_disk(), kept(TOTAL, 0));
    assert_eq!(host.layer_dirs(), 0);
    for id in [&id, &other] {
        host.adapter.destroy(id).expect("destroy");
    }
}

/// The directory of the disk fixtures of CI's `sandbox` legs (ADR-064):
/// file systems loop-mounted as root on the throwaway runner, listed in
/// its file `fixtures`. Unset or empty, `seal_disk_budget_on_real_file_systems`
/// skips.
const DISK_VAR: &str = "BONELI_SANDBOX_LINUX_DISK";

/// The fixture names that run must find, comma-separated, exactly.
const DISK_EXPECT_VAR: &str = "BONELI_SANDBOX_LINUX_DISK_EXPECT";

/// A disk fixture: a line `<name> <mount> <kind> <btrfs fsid or ->` of the
/// file `fixtures`; `<mount>/runner` is a directory of the runner's own.
struct DiskFixture {
    name: String,
    mount: PathBuf,
    kind: String,
    fsid: String,
}

impl DiskFixture {
    fn read(dir: &Path) -> Vec<DiskFixture> {
        let list = dir.join("fixtures");
        let text =
            fs::read_to_string(&list).unwrap_or_else(|e| panic!("read {}: {e}", list.display()));
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|line| {
                let words: Vec<&str> = line.split_whitespace().collect();
                assert_eq!(words.len(), 4, "a fixture line: {line:?}");
                DiskFixture {
                    name: words[0].to_string(),
                    mount: PathBuf::from(words[1]),
                    kind: words[2].to_string(),
                    fsid: words[3].to_string(),
                }
            })
            .collect()
    }

    /// The bytes the file system uses, after a `sync -f` of it: the used
    /// blocks of `statfs` on ext4 and xfs; on btrfs the `disk_used` of its
    /// data, metadata and system space, which counts every copy (raw).
    fn used(&self) -> u64 {
        let synced = std::process::Command::new("sync")
            .arg("-f")
            .arg(&self.mount)
            .status()
            .expect("run sync");
        assert!(synced.success(), "sync -f {}", self.mount.display());
        if self.kind == "btrfs" {
            return ["data", "metadata", "system"]
                .iter()
                .map(|space| {
                    let file = format!("/sys/fs/btrfs/{}/allocation/{space}/disk_used", self.fsid);
                    fs::read_to_string(&file)
                        .unwrap_or_else(|e| panic!("read {file}: {e}"))
                        .trim()
                        .parse::<u64>()
                        .expect("a number")
                })
                .sum();
        }
        let out = std::process::Command::new("stat")
            .args(["-f", "-c", "%b %f %S"])
            .arg(&self.mount)
            .output()
            .expect("run stat");
        assert!(out.status.success(), "stat -f {}", self.mount.display());
        let numbers: Vec<u64> = String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .map(|w| w.parse().expect("a number"))
            .collect();
        assert_eq!(numbers.len(), 3, "{numbers:?}");
        (numbers[0] - numbers[1]) * numbers[2]
    }

    /// A path for an adapter root on this fixture that does not exist yet.
    fn root(&self, tag: &str) -> PathBuf {
        self.mount
            .join("runner")
            .join(format!("{tag}-{}", std::process::id()))
    }
}

/// Builds a disk sample in the pod's workspace, in a directory of its own
/// name: `f<size>`, 2,000 files of `size` bytes, and `l<length>`, 2,000
/// symlinks with targets of `length` bytes, each with a 255-byte name (xfs
/// refuses a target longer than 1,024 bytes with ENAMETOOLONG, so the long
/// ones have 1,000);
/// `chains`, 200 chains of 14 directories with 248-byte names down to a
/// 1-byte file; `short`, 2,000 files of 60 bytes with 5-byte names; `big`,
/// one file of 64 MiB; `random`, one file of 64 MiB from `/dev/urandom`,
/// which a compressing mount cannot shrink, so it is written as many
/// extents there.
const DISK_SAMPLE: &str = r#"
my $s = shift;
my $n = 2000;
sub nm { sprintf("%s%04d", "n" x 251, $_[0]) }
sub put { my ($p, $len) = @_; open(my $f, ">", $p) or die "$p: $!"; print $f "x" x $len; close($f) or die "$p: $!"; }
mkdir($s) or die "$s: $!";
if ($s =~ /^f(\d+)$/) { my $len = $1; put("$s/" . nm($_), $len) for 0 .. $n - 1; }
elsif ($s =~ /^l(\d+)$/) { my $t = "t" x $1; for (0 .. $n - 1) { symlink($t, "$s/" . nm($_)) or die "$!"; } }
elsif ($s eq "chains") {
    for my $c (0 .. 199) {
        my $p = $s;
        for my $d (0 .. 13) { $p .= "/" . sprintf("%s%03d%02d", "d" x 243, $c, $d); mkdir($p) or die "$p: $!"; }
        put("$p/f", 1);
    }
}
elsif ($s eq "short") { put(sprintf("%s/%05d", $s, $_), 60) for 0 .. $n - 1; }
elsif ($s eq "big") { open(my $f, ">", "big/f") or die "$!"; print $f "x" x (1 << 20) for 1 .. 64; close($f) or die "$!"; }
elsif ($s eq "random") {
    open(my $r, "<", "/dev/urandom") or die "$!";
    open(my $f, ">", "random/f") or die "$!";
    for (1 .. 64) { read($r, my $b, 1 << 20) == 1 << 20 or die "short read"; print $f $b; }
    close($f) or die "$!";
}
else { die "no sample $s"; }
"#;

/// The samples of the sweep and their nodes, the sample's own directory
/// included.
const DISK_SAMPLES: [(&str, u64); 10] = [
    ("f1", 2_001),
    ("f2048", 2_001),
    ("f4095", 2_001),
    ("f4097", 2_001),
    ("l60", 2_001),
    ("l1000", 2_001),
    ("chains", 3_001),
    ("short", 2_001),
    ("big", 2),
    ("random", 2),
];

/// A Prepare pod for the samples: about 195 MiB of tmpfs pages and 17,000
/// inodes, with the dentries in its memory.
fn disk_pod(host: &Host) -> SandboxId {
    let mut spec = prepare();
    spec.limits.memory_bytes = 1 << 30;
    spec.limits.workspace_bytes = 256 << 20;
    spec.limits.workspace_inodes = 25_000;
    host.pod(&spec)
}

fn disk_sample(host: &Host, id: &SandboxId, sample: &str) {
    host.sh(id, &format!("perl - {sample} <<'EOF'\n{DISK_SAMPLE}\nEOF"));
}

/// The extents of the sample's regular files in the layer directory
/// `layer`, as `filefrag` counts them (FIEMAP, which merges physically
/// contiguous extents), for the report; a note where `filefrag` is not
/// there. Asked after the used bytes, so after a `sync -f`: no data is
/// held as delayed allocation any more.
fn extents(layer: &Path, sample: &str) -> String {
    let mut files = Vec::new();
    let mut pending = vec![layer.join(sample)];
    while let Some(at) = pending.pop() {
        let meta = fs::symlink_metadata(&at).expect("lstat");
        if meta.is_dir() {
            for entry in fs::read_dir(&at).expect("list") {
                pending.push(entry.expect("an entry").path());
            }
        } else if meta.is_file() {
            files.push(at);
        }
    }
    let mut found = 0u64;
    for batch in files.chunks(500) {
        let Ok(out) = std::process::Command::new("filefrag").args(batch).output() else {
            return String::from(", extents not counted (no filefrag)");
        };
        assert!(out.status.success(), "filefrag: {out:?}");
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let count = line.rsplit(": ").next().unwrap_or("");
            found += count
                .split_whitespace()
                .next()
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or_else(|| panic!("a filefrag line: {line:?}"));
        }
    }
    format!(", {found} extents in {} files", files.len())
}

/// The bytes of `st_blocks` of every node under `dir`, itself included.
fn block_bytes(dir: &Path) -> u64 {
    let mut total = 0;
    let mut pending = vec![dir.to_path_buf()];
    while let Some(at) = pending.pop() {
        let meta = fs::symlink_metadata(&at).expect("lstat");
        total += meta.blocks() * 512;
        if meta.is_dir() {
            for entry in fs::read_dir(&at).expect("list") {
                pending.push(entry.expect("an entry").path());
            }
        }
    }
    total
}

/// ADR-064 on the file systems ADR-057 measured: ext4, xfs with parent
/// pointers on and off, and btrfs, loop-mounted by CI's `sandbox` legs.
///
/// (a) The sweep: every sample sealed as its own layer with the default
/// budget, kept to the end so no inode chunk is reused, its charge
/// against what the file system's used bytes grew by, which it must cover;
/// printed with the share per node beyond `st_blocks`, the figure the
/// fixed charge stands for. (b) AC 2 of #208: the 1-byte-file sample, under
/// every cap of ADR-057 D1, sealed by an adapter whose budget is half its
/// charge, is refused and leaves nothing. (c) ADR-073 (#232): under a total
/// of 3/2 of that sample's charge one such layer seals, a second is refused
/// by the total and leaves no directory, and after a release it seals.
#[test]
#[ignore = "host: loop-mounted file systems (CI's disk fixtures)"]
fn seal_disk_budget_on_real_file_systems() {
    let base = std::env::var(DISK_VAR).unwrap_or_default();
    let expect = std::env::var(DISK_EXPECT_VAR).unwrap_or_default();
    if base.is_empty() {
        assert!(
            expect.is_empty(),
            "{DISK_EXPECT_VAR} is {expect:?}, but {DISK_VAR} is unset"
        );
        report(&format!(
            "seal_disk_budget_on_real_file_systems: skipped: {DISK_VAR} is unset (CI's sandbox \
             legs set it)"
        ));
        return;
    }
    let _runs = shared();
    let fixtures = DiskFixture::read(Path::new(&base));
    if !expect.is_empty() {
        let mut found: Vec<&str> = fixtures.iter().map(|f| f.name.as_str()).collect();
        let mut wanted: Vec<&str> = expect.split(',').collect();
        found.sort_unstable();
        wanted.sort_unstable();
        assert_eq!(found, wanted, "the fixtures against {DISK_EXPECT_VAR}");
    }
    // Every cell is printed before the coverage is asserted.
    let mut short = Vec::new();
    for fixture in &fixtures {
        let name = &fixture.name;
        // (a) The sweep.
        let host = Host::with_disk(
            "disk-sweep",
            Some(fixture.root("sweep")),
            DEFAULT_LAYER_DISK_BUDGET,
        );
        let id = disk_pod(&host);
        let mut sealed = Vec::new();
        let mut f1_charge = 0;
        for (sample, nodes) in DISK_SAMPLES {
            disk_sample(&host, &id, sample);
            let before = fixture.used();
            let started = std::time::Instant::now();
            let layer = host
                .adapter
                .seal(&id, &[path(sample)])
                .unwrap_or_else(|e| panic!("{name}: seal {sample}: {e}"));
            let took = started.elapsed().as_millis();
            let after = fixture.used();
            let charge = host.adapter.layer_charge(&layer).expect("a live layer");
            let number = layer.as_str().trim_start_matches("layer-");
            let blocks = block_bytes(&host.root.join("layers").join(number));
            // The layer directory is a node too.
            let nodes = nodes + 1;
            let used = after.saturating_sub(before);
            let beyond = (used as i128 - blocks as i128) / i128::from(nodes);
            report(&format!(
                "seal_disk_budget_on_real_file_systems: {name}: {sample}: {nodes} nodes, \
                 charge {charge} B, used {used} B, st_blocks {blocks} B, used beyond st_blocks \
                 {beyond} B a node, charge over used {:.3}, sealed in {took} ms{}",
                charge as f64 / used.max(1) as f64,
                extents(&host.root.join("layers").join(number), sample)
            ));
            if charge < used {
                short.push(format!(
                    "{name}: {sample}: charged {charge} B, the file system used {used} B"
                ));
            }
            if sample == "f1" {
                f1_charge = charge;
            }
            sealed.push(layer);
        }
        host.adapter.destroy(&id).expect("destroy");
        for layer in &sealed {
            host.adapter.release(layer).expect("release");
        }
        drop(host);

        // (b) Under every cap, over the budget.
        let budget = f1_charge / 2;
        let host = Host::with_disk("disk-ac2", Some(fixture.root("ac2")), budget);
        let id = disk_pod(&host);
        disk_sample(&host, &id, "f1");
        let caps = crate::tree::Caps::for_seal(256 << 20).expect("caps");
        // 2,000 files `f1/<255 bytes>` of 1 byte, and the directory.
        let (nodes, counted) = (2_001, 2_000 * (crate::tree::ENTRY_BYTES + 3 + 255 + 1));
        report(&format!(
            "seal_disk_budget_on_real_file_systems: {name}: f1 has {nodes} nodes of {} and \
             {counted} B of {} B; budget {budget} B, half its charge {f1_charge} B",
            caps.nodes, caps.bytes
        ));
        assert!(nodes <= caps.nodes && counted <= caps.bytes);
        let refusal = detail(host.adapter.seal(&id, &[path("f1")]));
        assert!(refusal.contains("disk budget"), "{name}: {refusal}");
        assert_eq!(
            fs::read_dir(host.root.join("layers"))
                .expect("list")
                .count(),
            0,
            "{name}: nothing left in the layer directory"
        );
        host.adapter.destroy(&id).expect("destroy");
        let why = detail(
            host.adapter
                .create(&with_layers(&[&LayerRef::new(String::from("layer-1"))])),
        );
        assert!(why.contains("unknown or released"), "{name}: {why}");
        report(&format!(
            "seal_disk_budget_on_real_file_systems: {name}: refused under {budget} B: {refusal}"
        ));
        drop(host);

        // (c) ADR-073: a total of 3/2 of the f1 sample's charge holds one
        // such layer, not two; a release makes room again.
        let total = f1_charge / 2 * 3;
        let host = Host::with_total_at(
            "disk-total",
            Some(fixture.root("total")),
            DEFAULT_LAYER_DISK_BUDGET,
            total,
        );
        let id = disk_pod(&host);
        disk_sample(&host, &id, "f1");
        let first = host
            .adapter
            .seal(&id, &[path("f1")])
            .unwrap_or_else(|e| panic!("{name}: seal f1 under the total: {e}"));
        let charge = host.adapter.layer_charge(&first).expect("a live layer");
        let refusal = detail(host.adapter.seal(&id, &[path("f1")]));
        assert!(refusal.contains(BY_TOTAL), "{name}: {refusal}");
        assert_eq!(host.layer_dirs(), 1, "{name}: no second directory");
        assert_eq!(host.adapter.layer_disk(), kept(total, charge), "{name}");
        host.adapter.release(&first).expect("release");
        let again = host
            .adapter
            .seal(&id, &[path("f1")])
            .unwrap_or_else(|e| panic!("{name}: seal f1 after the release: {e}"));
        report(&format!(
            "seal_disk_budget_on_real_file_systems: {name}: total {total} B: f1 charged \
             {charge} B, the second refused: {refusal}"
        ));
        host.adapter.destroy(&id).expect("destroy");
        host.adapter.release(&again).expect("release");
        assert_eq!(host.adapter.layer_disk(), kept(total, 0), "{name}");
    }
    report(&format!(
        "seal_disk_budget_on_real_file_systems: {} fixtures",
        fixtures.len()
    ));
    assert!(short.is_empty(), "charges below the used bytes: {short:#?}");
}

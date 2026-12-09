//! The host preflight on this host and on every `create` (ADR-042, D9).

use super::*;
use crate::preflight::{self, Sources};
use crate::{HostGap, OpenError, Overridden};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;

/// The checks this host is expected to refuse without overrides, by id,
/// comma-separated; unset or empty: none.
const EXPECT_VAR: &str = "BONELI_SANDBOX_LINUX_EXPECT_REFUSED";

const IDS: [&str; 7] = [
    "features",
    "nsdelegate",
    "module-autoload",
    "supplementary-groups",
    "binfmt-interpreter",
    "ext4-fast-commit",
    "yama-ptrace-scope",
];

/// The id of the root's check, which `root_file_system_matches_this_host`
/// tests apart: it looks at an adapter root, not at the host alone.
const ROOT_ID: &str = "ext4-fast-commit";

/// Yama's scope in a [`FakeProc`] (ADR-060).
const YAMA: &str = "proc/sys/kernel/yama/ptrace_scope";

/// The ids `BONELI_SANDBOX_LINUX_EXPECT_REFUSED` names.
fn expected_ids() -> BTreeSet<String> {
    std::env::var(EXPECT_VAR)
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| {
            assert!(IDS.contains(&s), "{EXPECT_VAR}: unknown id {s:?}");
            s.to_string()
        })
        .collect()
}

fn ids<'a>(gaps: impl IntoIterator<Item = &'a HostGap>) -> BTreeSet<String> {
    gaps.into_iter().map(|g| g.id().to_string()).collect()
}

/// The preflight's verdict on this host, without overrides, is the set
/// `BONELI_SANDBOX_LINUX_EXPECT_REFUSED` names, exactly; with the test
/// overrides the same checks run and are reported instead.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn preflight_matches_this_host() {
    let _runs = shared();
    // The probe checks the delegation of this process's own cgroup, which
    // the harness sets up.
    drop(parent());
    let mut expected = expected_ids();
    expected.remove(ROOT_ID);
    let refused = match preflight::check(&Sources::host(), HostOverrides::default()) {
        Ok(overridden) => {
            assert_eq!(overridden, vec![], "nothing to override without overrides");
            vec![]
        }
        Err(gaps) => gaps,
    };
    for gap in &refused {
        report(&format!("preflight_matches_this_host: refused: {gap}"));
    }
    assert_eq!(ids(&refused), expected, "{EXPECT_VAR}");
    let overridable: BTreeSet<String> = refused
        .iter()
        .filter(|g| g.override_name().is_some())
        .map(|g| g.id().to_string())
        .collect();
    // What the preflight adds to every `create` here (ADR-042, D9).
    let mut times: Vec<std::time::Duration> = (0..20)
        .map(|_| {
            let start = std::time::Instant::now();
            let _ = preflight::check(&Sources::host(), overrides());
            start.elapsed()
        })
        .collect();
    times.sort_unstable();
    let ms = |d: std::time::Duration| d.as_secs_f64() * 1000.0;
    report(&format!(
        "preflight_matches_this_host: one preflight over 20 runs: min {:.1} ms, median {:.1} ms, max {:.1} ms",
        ms(times[0]),
        ms(times[10]),
        ms(times[19])
    ));
    if overridable.len() == refused.len() {
        let overridden = preflight::check(&Sources::host(), overrides()).expect("overridden");
        let reported = overridden.iter().map(|o| match o {
            Overridden::Host(gap) => gap,
            other => panic!("not the preflight's: {other}"),
        });
        assert_eq!(ids(reported), overridable);
    }
}

/// The lines of a mountinfo text as bytes (ADR-063), the empty one after
/// the last `\n` left out.
fn lines(mountinfo: &[u8]) -> impl Iterator<Item = &[u8]> {
    mountinfo
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
}

/// A procfs and sysfs for the preflight: this host's status and mountinfo,
/// modules disabled, no binfmt_misc, Yama's scope at 1, and the file
/// system of the tests' scratch directories as ext4 without fast commits on
/// a device of its own, with the probe seam (ADR-049). The host's own
/// checks then decide nothing but `boneli-sys`'s probe, the root and Yama
/// checks decide the same on every host
/// (`fake_proc_root_check_is_host_independent`,
/// `fake_proc_yama_check_is_host_independent`), and a test changes one
/// file.
struct FakeProc(Scratch);

impl FakeProc {
    fn new(tag: &str) -> FakeProc {
        let scratch = Scratch::new(tag);
        for (to, from) in [
            ("proc/self/status", "/proc/self/status"),
            ("proc/self/mountinfo", "/proc/self/mountinfo"),
        ] {
            let path = scratch.path(to);
            fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir -p");
            // Not `fs::copy`: a procfs file has no size to copy by.
            let text = fs::read(from).unwrap_or_else(|e| panic!("read {from}: {e}"));
            fs::write(&path, text).expect("write");
        }
        let fake = FakeProc(scratch);
        fake.write("proc/sys/kernel/modules_disabled", "1\n");
        fake.write(YAMA, "1\n");
        // Every scratch directory sits beside the test binary, on one file
        // system: the adapters' roots too.
        fake.ext4_at(&fake.0.path("."), (0, 0));
        fake
    }

    fn write(&self, rel: &str, content: impl AsRef<[u8]>) {
        let path = self.0.path(rel);
        fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir -p");
        fs::write(&path, content).expect("write");
    }

    /// The fake procfs and sysfs, and the probe seam.
    fn sources(&self) -> Sources {
        Sources {
            proc: self.0.path("proc"),
            sys: self.0.path("sys"),
            probe: fixture_probe,
            ..Sources::host()
        }
    }

    /// The status with the runner's gid as a second group too, or without.
    fn groups(&self, extra: bool) {
        let real = fs::read_to_string("/proc/self/status").expect("status");
        let gid = real
            .lines()
            .find_map(|l| l.strip_prefix("Gid:"))
            .and_then(|l| l.split_ascii_whitespace().nth(1))
            .expect("a Gid: line");
        let other = gid.parse::<u32>().expect("a gid").wrapping_add(1);
        let groups = if extra {
            format!("Groups:\t{other} {gid} \n")
        } else {
            format!("Groups:\t{gid} \n")
        };
        let text: String = real
            .lines()
            .map(|l| {
                if l.starts_with("Groups:") {
                    groups.clone()
                } else {
                    format!("{l}\n")
                }
            })
            .collect();
        self.write("proc/self/status", &text);
    }
}

/// Every `create` runs the preflight, not only `new`: a cgroup2 remount
/// without nsdelegate while the adapter lives refuses the next pod, with
/// the remedy, and what an override lets through is reported per create.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn create_runs_the_preflight() {
    let _runs = shared();
    let fake = FakeProc::new("preflight-create");
    let mut host = Host::new("preflight-create");
    host.adapter.sources = fake.sources();
    fake.groups(false);
    let id = host.pod(&spec());
    host.adapter.destroy(&id).expect("destroy");
    let host_gaps = |host: &Host| {
        host.adapter
            .overridden()
            .into_iter()
            .filter(|o| matches!(o, Overridden::Host(_)))
            .count()
    };
    assert_eq!(host_gaps(&host), 0);

    let mountinfo = fs::read(fake.0.path("proc/self/mountinfo")).expect("read");
    let without: Vec<u8> = lines(&mountinfo)
        .flat_map(|l| {
            let mut line = match std::str::from_utf8(l) {
                Ok(text) => text
                    .replace(",nsdelegate", "")
                    .replace("nsdelegate,", "")
                    .into_bytes(),
                // A mount point that is not UTF-8 (ADR-063): as it is.
                Err(_) => l.to_vec(),
            };
            line.push(b'\n');
            line
        })
        .collect();
    fake.write("proc/self/mountinfo", &without);
    let why = detail(host.adapter.create(&spec()));
    assert!(
        why.contains("nsdelegate") && why.contains("remount,nsdelegate"),
        "{why}"
    );
    assert_eq!(host.pod_dirs(), 0, "nothing was started");
    fake.write("proc/self/mountinfo", &mountinfo);

    // Supplementary groups under the override: the pod starts, and the
    // override is reported until a create no longer needs it.
    fake.groups(true);
    let id = host.pod(&spec());
    let said: Vec<String> = host
        .adapter
        .overridden()
        .iter()
        .map(|o| o.to_string())
        .collect();
    assert!(
        said.iter()
            .any(|s| s.starts_with("allow_supplementary_groups: ")),
        "{said:?}"
    );
    host.adapter.destroy(&id).expect("destroy");
    fake.groups(false);
    let id = host.pod(&spec());
    assert_eq!(host_gaps(&host), 0);
    host.adapter.destroy(&id).expect("destroy");

    // Yama's scope lowered while the adapter lives: the next create reports
    // the override, and once it is raised again nothing (ADR-060, D3).
    fake.write(YAMA, "0\n");
    let id = host.pod(&spec());
    let said: Vec<String> = host
        .adapter
        .overridden()
        .iter()
        .map(|o| o.to_string())
        .collect();
    assert!(
        said.iter()
            .any(|s| s.starts_with("allow_yama_ptrace_scope: ")),
        "{said:?}"
    );
    host.adapter.destroy(&id).expect("destroy");
    fake.write(YAMA, "1\n");
    let id = host.pod(&spec());
    assert_eq!(host_gaps(&host), 0);
    host.adapter.destroy(&id).expect("destroy");
}

/// `new` refuses a host whose Yama scope is 0, with the sysctl and the
/// override named, and creates nothing; under the override it builds and
/// reports exactly that gap (ADR-060).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn new_refuses_yama_scope_0() {
    let _runs = shared();
    let fake = FakeProc::new("preflight-yama");
    fake.groups(false);
    fake.write(YAMA, "0\n");
    let scratch = Scratch::new("preflight-yama-root");
    let with = |host: HostOverrides| {
        LinuxSandbox::new_in(
            LinuxSandboxConfig {
                parent: parent(),
                root: scratch.path("root"),
                rootfs: Box::new(TestRootfs {
                    images: BTreeMap::new(),
                    leases: SharedLeases::default(),
                }),
                host,
                shim: None,
                layer_disk_budget: DEFAULT_LAYER_DISK_BUDGET,
                total_layer_disk_budget: DEFAULT_TOTAL_LAYER_DISK_BUDGET,
            },
            Ok(own_cgroup()),
            fake.sources(),
        )
    };
    let refused = with(HostOverrides::default()).expect_err("refused");
    assert!(
        matches!(&refused, OpenError::Host(gaps)
            if gaps.len() == 1 && gaps[0].id() == "yama-ptrace-scope"),
        "{refused}"
    );
    let text = refused.to_string();
    assert!(
        text.contains("kernel.yama.ptrace_scope") && text.contains("allow_yama_ptrace_scope"),
        "{text}"
    );
    assert!(!scratch.path("root").exists(), "nothing was created");
    let adapter = with(HostOverrides {
        allow_yama_ptrace_scope: true,
        ..HostOverrides::default()
    })
    .expect("the override");
    let said: Vec<String> = adapter.overridden().iter().map(|o| o.to_string()).collect();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].starts_with("allow_yama_ptrace_scope: "), "{said:?}");
}

/// The fixture decides the Yama check the same way on every host: the dev
/// host and the floor guest read 0, the CI legs 1, and the fake procfs
/// reads its own file, never the host's (the lesson of #179's review).
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn fake_proc_yama_check_is_host_independent() {
    let _runs = shared();
    // The probe checks the delegation of this process's own cgroup, which
    // the harness sets up.
    drop(parent());
    let fake = FakeProc::new("fake-proc-yama");
    fake.groups(false);
    let sources = fake.sources();
    assert_eq!(
        preflight::check(&sources, HostOverrides::default()),
        Ok(vec![])
    );
    fake.write(YAMA, "0\n");
    let refused = preflight::check(&sources, HostOverrides::default()).expect_err("refused");
    assert_eq!(
        ids(&refused),
        BTreeSet::from([String::from("yama-ptrace-scope")])
    );
}

/// `new` refuses a host the preflight refuses, names the override and
/// creates nothing.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn new_runs_the_preflight() {
    let _runs = shared();
    let fake = FakeProc::new("preflight-new");
    fake.groups(true);
    let scratch = Scratch::new("preflight-new-root");
    let with = |host: HostOverrides| {
        LinuxSandbox::new_in(
            LinuxSandboxConfig {
                parent: parent(),
                root: scratch.path("root"),
                rootfs: Box::new(TestRootfs {
                    images: BTreeMap::new(),
                    leases: SharedLeases::default(),
                }),
                host,
                shim: None,
                layer_disk_budget: DEFAULT_LAYER_DISK_BUDGET,
                total_layer_disk_budget: DEFAULT_TOTAL_LAYER_DISK_BUDGET,
            },
            Ok(own_cgroup()),
            fake.sources(),
        )
    };
    let refused = with(HostOverrides::default()).expect_err("refused");
    assert!(matches!(&refused, OpenError::Host(gaps) if gaps.len() == 1));
    let text = refused.to_string();
    assert!(
        text.contains("supplementary group") && text.contains("allow_supplementary_groups"),
        "{text}"
    );
    assert!(!scratch.path("root").exists(), "nothing was created");
    let adapter = with(HostOverrides {
        allow_supplementary_groups: true,
        ..HostOverrides::default()
    })
    .expect("the override");
    let said: Vec<String> = adapter.overridden().iter().map(|o| o.to_string()).collect();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].starts_with("allow_supplementary_groups: "),
        "{said:?}"
    );
}

/// The fast commit check of ADR-049 on this host: a fresh root beside the
/// other tests' roots, with the real probe, refuses exactly when
/// `BONELI_SANDBOX_LINUX_EXPECT_REFUSED` names `ext4-fast-commit`. Prints
/// what it read.
#[test]
#[ignore = "host: the file system of the test's target directory"]
fn root_file_system_matches_this_host() {
    let scratch = Scratch::new("fast-commit-host");
    let root = scratch.path("root");
    fs::create_dir(&root).expect("mkdir root");
    let sources = Sources::host();
    let (major, minor) = preflight::dev_numbers(fs::metadata(&root).expect("stat").dev());
    let mountinfo = fs::read("/proc/self/mountinfo").expect("mountinfo");
    let kind = preflight::mount_type(&mountinfo, major, minor)
        .map(|k| k.map(|k| k.escape_ascii().to_string()));
    let device = fs::read_link(format!("/sys/dev/block/{major}:{minor}"))
        .ok()
        .and_then(|t| t.file_name().map(|n| n.to_string_lossy().into_owned()));
    let start = std::time::Instant::now();
    let found = preflight::root_file_system(
        &sources,
        &root,
        HostOverrides::default(),
        preflight::FAST_COMMIT_PROBES,
    );
    let took = start.elapsed();
    let counters = device.as_ref().map(|d| {
        fs::read_to_string(format!("/proc/fs/ext4/{d}/fc_info"))
            .map_err(|e| e.to_string())
            .and_then(|t| preflight::fc_counters(&t))
    });
    report(&format!(
        "root_file_system_matches_this_host: device {major}:{minor} ({device:?}), type \
         {kind:?}, fc_info (commits, ineligible) {counters:?}, {:.1} ms: {found:?}",
        took.as_secs_f64() * 1000.0
    ));
    assert!(
        !root.join("fast-commit-probe").exists(),
        "the probe removes its file"
    );
    let refused = match found {
        Ok(None) => false,
        Err(gap) => {
            assert_eq!(gap.id(), ROOT_ID);
            true
        }
        Ok(Some(o)) => panic!("overridden without an override: {o}"),
    };
    assert_eq!(
        refused,
        expected_ids().contains(ROOT_ID),
        "{EXPECT_VAR}: {ROOT_ID}"
    );
}

/// The variable that tells a re-run of this binary that it runs inside
/// `unshare -Urm`.
const IN_USERNS: &str = "BONELI_SANDBOX_LINUX_TEST_IN_USERNS";

/// The bytes of the mount point `root_check_ignores_a_non_utf8_mount_point`
/// makes: two bytes above 0x7f, which the kernel prints raw, a `#`, also
/// raw, and a blank, a backslash, a tab and a newline, which it escapes.
const ODD_NAME: &[u8] = b"m\xff\x80 \\#\t\nz";

/// ADR-063: a mount point that is not UTF-8 changes nothing in the root's
/// check. In a user and mount namespace of its own, the test mounts a
/// tmpfs at [`ODD_NAME`], reads the kernel's line for it back through the
/// preflight's parser (the round trip from the kernel's printer), and
/// requires the verdict on a fresh root to be the one before the mount.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn root_check_ignores_a_non_utf8_mount_point() {
    if std::env::var_os(IN_USERNS).is_none() {
        let run = std::process::Command::new("unshare")
            .args(["-Urm", "--"])
            .arg(std::env::current_exe().expect("current_exe"))
            .args([
                "--exact",
                "host::preflight::root_check_ignores_a_non_utf8_mount_point",
                "--ignored",
                "--nocapture",
            ])
            .env(IN_USERNS, "1")
            .output()
            .expect("run unshare");
        // Captured, so that the run's own summary line does not stand
        // beside this binary's (the floor leg checks every one), and
        // checked to have run the test.
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&run.stdout),
            String::from_utf8_lossy(&run.stderr)
        );
        assert!(
            run.status.success() && text.contains("1 passed"),
            "the run in the namespace failed: {}\n{text}",
            run.status
        );
        // The child's report lines, for the job log.
        for line in text.lines().filter_map(|l| l.strip_prefix(REPORT)) {
            report(line);
        }
        return;
    }
    let scratch = Scratch::new("non-utf8-mount");
    let root = scratch.path("root");
    fs::create_dir(&root).expect("mkdir root");
    let verdict = |when: &str| {
        let found = preflight::root_file_system(
            &Sources::host(),
            &root,
            HostOverrides::default(),
            preflight::FAST_COMMIT_PROBES,
        );
        report(&format!(
            "root_check_ignores_a_non_utf8_mount_point: {when}: {found:?}"
        ));
        found
    };
    let before = verdict("before the mount");
    let point = scratch.0.join(OsStr::from_bytes(ODD_NAME));
    fs::create_dir(&point).expect("mkdir the mount point");
    let status = std::process::Command::new("mount")
        .args(["-t", "tmpfs", "none"])
        .arg(&point)
        .status()
        .expect("run mount");
    assert!(status.success(), "mount at {}", point.display());
    let (major, minor) = preflight::dev_numbers(fs::metadata(&point).expect("stat").dev());
    let mountinfo = fs::read("/proc/self/mountinfo").expect("mountinfo");
    let printed: Vec<&[u8]> = lines(&mountinfo)
        .filter(|l| l.split(|b| *b == b' ').nth(2) == Some(format!("{major}:{minor}").as_bytes()))
        .collect();
    let found = preflight::mount_lines(&mountinfo, major, minor);
    let after = verdict("after the mount");
    let unmounted = std::process::Command::new("umount").arg(&point).status();
    let found = found.expect("the tmpfs line parses");
    assert_eq!(found.len(), 1, "{printed:?}");
    assert_eq!(
        found[0].point.as_os_str().as_bytes(),
        point.as_os_str().as_bytes(),
        "the kernel printed {:?}",
        printed
            .iter()
            .map(|l| l.escape_ascii().to_string())
            .collect::<Vec<_>>()
    );
    assert_eq!(found[0].kind, b"tmpfs");
    let id = |v: &Result<Option<Overridden>, HostGap>| match v {
        Ok(None) => String::from("passed"),
        Ok(Some(o)) => panic!("overridden without an override: {o}"),
        Err(gap) => gap.id().to_string(),
    };
    assert_eq!(id(&after), id(&before), "{after:?} / {before:?}");
    assert!(!format!("{after:?}").contains("UTF-8"), "{after:?}");
    assert!(unmounted.is_ok_and(|s| s.success()), "umount");
}

/// The probe seam of the tests below, per test thread: `new` and `create`
/// run the check on the caller's thread.
#[derive(Default)]
struct Probe {
    calls: u32,
    /// The call that writes one commit into `fc_info`.
    moves_on: Option<u32>,
    fc_info: Option<PathBuf>,
}

thread_local! {
    static PROBE: RefCell<Probe> = RefCell::new(Probe::default());
}

fn fixture_probe(_root: &Path) -> io::Result<()> {
    PROBE.with(|p| {
        let mut p = p.borrow_mut();
        p.calls += 1;
        if p.moves_on == Some(p.calls) {
            let file = p.fc_info.clone().expect("an fc_info to move");
            fs::write(file, fc_info(1, 0)).expect("write fc_info");
        }
        Ok(())
    })
}

fn reset_probe(moves_on: Option<u32>, fc_info: Option<PathBuf>) {
    PROBE.with(|p| {
        *p.borrow_mut() = Probe {
            calls: 0,
            moves_on,
            fc_info,
        };
    });
}

fn probe_calls() -> u32 {
    PROBE.with(|p| p.borrow().calls)
}

fn fc_info(commits: u64, ineligible: u64) -> String {
    format!("fc stats:\n{commits} commits\n{ineligible} ineligible\n0 numblks\n")
}

impl FakeProc {
    /// The file system of `dir` as ext4 on device `vdz`: the type of its
    /// mountinfo lines set to ext4 (the lines stay, the mount at `/` among
    /// them), or one such line added where none names its device (a btrfs
    /// subvolume); a sysfs link, and an `fc_info` of `counters`. Returns
    /// the `fc_info` path.
    fn ext4_at(&self, dir: &Path, counters: (u64, u64)) -> PathBuf {
        let (major, minor) = preflight::dev_numbers(fs::metadata(dir).expect("stat").dev());
        let dev = format!("{major}:{minor}");
        let mountinfo = fs::read(self.0.path("proc/self/mountinfo")).expect("read");
        let mut named = false;
        let mut text: Vec<u8> = Vec::new();
        for l in lines(&mountinfo) {
            let mut fields: Vec<&[u8]> = l.split(|b| *b == b' ').collect();
            match fields.iter().position(|f| *f == b"-") {
                Some(sep)
                    if fields.get(2).copied() == Some(dev.as_bytes()) && sep + 1 < fields.len() =>
                {
                    named = true;
                    fields[sep + 1] = b"ext4";
                    text.extend(fields.join(&b' '));
                }
                _ => text.extend_from_slice(l),
            }
            text.push(b'\n');
        }
        if !named {
            text.extend(format!("999 1 {dev} / /fake-ext4 rw - ext4 /dev/vdz rw\n").into_bytes());
        }
        self.write("proc/self/mountinfo", &text);
        let link = self.0.path(&format!("sys/dev/block/{dev}"));
        fs::create_dir_all(link.parent().expect("a parent")).expect("mkdir -p");
        let _ = fs::remove_file(&link);
        std::os::unix::fs::symlink("../../devices/virtual/block/vdz", &link).expect("symlink");
        self.counters(counters)
    }

    fn counters(&self, (commits, ineligible): (u64, u64)) -> PathBuf {
        self.write("proc/fs/ext4/vdz/fc_info", fc_info(commits, ineligible));
        self.0.path("proc/fs/ext4/vdz/fc_info")
    }
}

/// A root on ext4 with fast commits: `new` refuses and removes the root it
/// made, after as many probes as it took; under the override it keeps the
/// root and reports the gap. Every `create` reads the counters again
/// without a probe and refuses once they move, with no pod left.
#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation"]
fn refused_root_is_removed() {
    let _runs = shared();
    let fake = FakeProc::new("fast-commit-new");
    fake.groups(false);
    let scratch = Scratch::new("fast-commit-new-root");
    let info = fake.ext4_at(&scratch.path("."), (0, 1));
    let sources = fake.sources();
    let with = |host: HostOverrides| {
        LinuxSandbox::new_in(
            LinuxSandboxConfig {
                parent: parent(),
                root: scratch.path("root"),
                rootfs: Box::new(TestRootfs {
                    images: BTreeMap::new(),
                    leases: SharedLeases::default(),
                }),
                host,
                shim: None,
                layer_disk_budget: DEFAULT_LAYER_DISK_BUDGET,
                total_layer_disk_budget: DEFAULT_TOTAL_LAYER_DISK_BUDGET,
            },
            Ok(own_cgroup()),
            sources.clone(),
        )
    };
    // Counters that moved already: no probe.
    reset_probe(None, None);
    let refused = with(HostOverrides::default()).expect_err("refused");
    assert!(
        matches!(&refused, OpenError::Host(gaps) if gaps.len() == 1 && gaps[0].id() == ROOT_ID),
        "{refused}"
    );
    let text = refused.to_string();
    assert!(
        text.contains("fast commits") && text.contains("allow_ext4_fast_commit"),
        "{text}"
    );
    assert_eq!(probe_calls(), 0);
    assert!(!scratch.path("root").exists(), "the root was removed");
    // Counters that move on the second probe.
    fake.counters((0, 0));
    reset_probe(Some(2), Some(info));
    with(HostOverrides::default()).expect_err("refused");
    assert_eq!(probe_calls(), 2);
    assert!(!scratch.path("root").exists(), "the root was removed");
    // Under the override: the root stays, and the gap is reported.
    let over = HostOverrides {
        allow_ext4_fast_commit: true,
        ..HostOverrides::default()
    };
    let adapter = with(over).expect("the override");
    assert!(scratch.path("root").is_dir());
    let said: Vec<String> = adapter.overridden().iter().map(|o| o.to_string()).collect();
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].starts_with("allow_ext4_fast_commit: "), "{said:?}");
    // A `create` reports it again (this adapter has no image, so the pod
    // fails after the preflight).
    let why = detail(adapter.create(&spec()));
    assert!(!why.contains("fast commits"), "{why}");
    let again: Vec<String> = adapter.overridden().iter().map(|o| o.to_string()).collect();
    assert_eq!(again, said);
    assert_eq!(probe_calls(), 2, "create does not probe");
    drop(adapter);
    assert!(!scratch.path("root").exists(), "a drop removes the root");

    // `create`: counters that stay 0 let pods start, without a probe; once
    // they move, the next `create` refuses and starts nothing.
    let mut host = Host::new("fast-commit-create");
    let info = fake.ext4_at(&host.scratch.path("."), (0, 0));
    host.adapter.sources = fake.sources();
    reset_probe(None, None);
    let id = host.pod(&spec());
    host.adapter.destroy(&id).expect("destroy");
    assert_eq!(probe_calls(), 0, "create does not probe");
    fs::write(&info, fc_info(1, 0)).expect("move the counters");
    let why = detail(host.adapter.create(&spec()));
    assert!(
        why.contains("fast commits") && why.contains("allow_ext4_fast_commit"),
        "{why}"
    );
    assert_eq!(probe_calls(), 0, "create does not probe");
    assert_eq!(host.pod_dirs(), 0, "nothing was started");
}

/// The fixture of the preflight's host tests decides the root check the
/// same way on every host, whatever file system the test binary sits on
/// (btrfs, ext4 with or without fast commits, tmpfs): through its own
/// device, its own `fc_info` and the probe seam, never the host's. A fake
/// procfs without `fc_info` refused every root on an ext4 runner (review
/// of PR #186).
#[test]
fn fake_proc_root_check_is_host_independent() {
    let fake = FakeProc::new("fake-proc-root");
    let root = fake.0.path("root");
    fs::create_dir(&root).expect("mkdir root");
    let check = || {
        preflight::root_file_system(
            &fake.sources(),
            &root,
            HostOverrides::default(),
            preflight::FAST_COMMIT_PROBES,
        )
    };
    // The fake's counters read 0: the seam probes as often as asked, and
    // the check passes.
    reset_probe(None, None);
    assert_eq!(check(), Ok(None));
    assert_eq!(
        probe_calls(),
        preflight::FAST_COMMIT_PROBES,
        "the fake device's counters were read"
    );
    // The fake's counters decide: once they moved, the root is refused
    // without a probe.
    let info = fake.counters((1, 0));
    reset_probe(None, None);
    match check() {
        Err(gap) => assert_eq!(gap.id(), ROOT_ID),
        other => panic!("not refused: {other:?}"),
    }
    assert_eq!(probe_calls(), 0);
    // Without its `fc_info` the fixture could not tell, on every host.
    fs::remove_file(&info).expect("rm fc_info");
    match check() {
        Err(gap) => assert!(gap.to_string().contains("cannot be told"), "{gap}"),
        other => panic!("not refused: {other:?}"),
    }
}

/// The directory of the floor guest's stacked fixtures (`tools/floor-guest.sh
/// stacked`); unset or empty, `stacked_roots_on_real_overlays` skips.
const STACKED_VAR: &str = "BONELI_SANDBOX_LINUX_STACKED";

/// What a verdict of the root check was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    FastCommits,
    CannotTell,
    Passes,
}

/// The stacked-root check of ADR-049 D7 on real overlays over loop-mounted
/// ext4 with and without fast commits, and a tmpfs, and on one whose upper
/// directory a read-only overlay covers (ADR-067) (made by the floor
/// guest's `stacked` step): each fresh root gets the verdict of its
/// fixture, by kind, with the real stat, mark and probes. Prints every
/// verdict and a summary line `floor.yml` looks for.
#[test]
#[ignore = "host: overlays over loop-mounted ext4 (the floor guest's stacked step)"]
fn stacked_roots_on_real_overlays() {
    let base = std::env::var(STACKED_VAR).unwrap_or_default();
    if base.is_empty() {
        report(&format!(
            "stacked_roots_on_real_overlays: skipped: {STACKED_VAR} is unset (the floor guest \
             sets it)"
        ));
        return;
    }
    let base = PathBuf::from(base);
    // In this order: the first `ovl-fc` check probes, so its counters have
    // moved by the last one.
    let cases: [(&str, u32, Verdict); 8] = [
        (
            "ovl-fc",
            preflight::FAST_COMMIT_PROBES,
            Verdict::FastCommits,
        ),
        ("ovl-nofc", preflight::FAST_COMMIT_PROBES, Verdict::Passes),
        ("ovl-tmpfs", preflight::FAST_COMMIT_PROBES, Verdict::Passes),
        (
            "fc/plain",
            preflight::FAST_COMMIT_PROBES,
            Verdict::FastCommits,
        ),
        (
            "ovl-stale",
            preflight::FAST_COMMIT_PROBES,
            Verdict::CannotTell,
        ),
        (
            "ovl-mirror",
            preflight::FAST_COMMIT_PROBES,
            Verdict::CannotTell,
        ),
        ("ovl-nofc", 0, Verdict::Passes),
        ("ovl-fc", 0, Verdict::FastCommits),
    ];
    let mut expected = 0;
    for (n, (dir, probes, want)) in cases.iter().enumerate() {
        let root = base
            .join(dir)
            .join(format!("root-{}-{n}", std::process::id()));
        fs::create_dir(&root).unwrap_or_else(|e| panic!("mkdir {}: {e}", root.display()));
        let start = std::time::Instant::now();
        let found =
            preflight::root_file_system(&Sources::host(), &root, HostOverrides::default(), *probes);
        let took = start.elapsed();
        // Empty: the mark and the probes removed their files.
        fs::remove_dir(&root).unwrap_or_else(|e| panic!("rmdir {}: {e}", root.display()));
        let (got, text) = match &found {
            Ok(None) => (Verdict::Passes, String::new()),
            Err(gap) => {
                assert_eq!(gap.id(), ROOT_ID);
                let text = gap.to_string();
                if text.contains("cannot be told") {
                    (Verdict::CannotTell, text)
                } else {
                    assert!(text.contains("with fast commits"), "{text}");
                    (Verdict::FastCommits, text)
                }
            }
            Ok(Some(o)) => panic!("overridden without an override: {o}"),
        };
        report(&format!(
            "stacked_roots_on_real_overlays: {dir}, {probes} probes, {:.1} ms: {got:?}: {text}",
            took.as_secs_f64() * 1000.0
        ));
        assert_eq!(got, *want, "{dir}, {probes} probes: {text}");
        match (*dir, *probes) {
            // The symlink in upperdir= was followed to the loop device.
            ("ovl-fc", 3) => assert!(
                text.contains("is on overlay, whose upper directory")
                    && text.contains("/fc-link/")
                    && text.contains("device loop"),
                "{text}"
            ),
            ("fc/plain", _) => assert!(
                !text.contains("is on overlay") && text.contains("device loop"),
                "{text}"
            ),
            ("ovl-stale", _) => assert!(text.contains("did not appear"), "{text}"),
            // The mark showed through the read-only overlay over the upper
            // directory's path; its type is listed nodev (ADR-067).
            ("ovl-mirror", _) => assert!(
                text.contains("is on overlay, whose upper directory")
                    && text.contains("/nofc/m/upper is on overlay, which is not shown to keep")
                    && text.contains("lists it as nodev"),
                "{text}"
            ),
            ("ovl-nofc", 3) => {
                // Three real probes through the overlay left the upper's
                // counters at 0.
                let (dev, _) = fs::metadata(base.join("nofc"))
                    .map(|m| (m.dev(), m.ino()))
                    .expect("stat nofc");
                let (major, minor) = preflight::dev_numbers(dev);
                let device = fs::read_link(format!("/sys/dev/block/{major}:{minor}"))
                    .expect("its sysfs link");
                let name = device.file_name().expect("a name").to_string_lossy();
                let info = fs::read_to_string(format!("/proc/fs/ext4/{name}/fc_info"))
                    .expect("its fc_info");
                assert_eq!(preflight::fc_counters(&info), Ok((0, 0)), "{name}");
            }
            _ => {}
        }
        expected += 1;
    }
    report(&format!(
        "stacked_roots_on_real_overlays: {expected} of {} verdicts as expected",
        cases.len()
    ));
}

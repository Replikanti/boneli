//! The host preflight on this host and on every `create` (ADR-042, D9).

use super::*;
use crate::preflight::{self, Sources};
use crate::{HostGap, OpenError, Overridden};
use std::collections::BTreeSet;

/// The checks this host is expected to refuse without overrides, by id,
/// comma-separated; unset or empty: none.
const EXPECT_VAR: &str = "BONELI_SANDBOX_LINUX_EXPECT_REFUSED";

const IDS: [&str; 5] = [
    "features",
    "nsdelegate",
    "module-autoload",
    "supplementary-groups",
    "binfmt-interpreter",
];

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
    let expected: BTreeSet<String> = std::env::var(EXPECT_VAR)
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| {
            assert!(IDS.contains(&s), "{EXPECT_VAR}: unknown id {s:?}");
            s.to_string()
        })
        .collect();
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

/// A procfs for the preflight: this host's status and mountinfo, modules
/// disabled, no binfmt_misc. The host's own checks then decide nothing but
/// `boneli-sys`'s probe, and a test changes one file.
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
        fake
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.0.path(rel);
        fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir -p");
        fs::write(&path, content).expect("write");
    }

    fn sources(&self) -> Sources {
        Sources {
            proc: self.0.path("proc"),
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

    let mountinfo = fs::read_to_string(fake.0.path("proc/self/mountinfo")).expect("read");
    let without: String = mountinfo
        .lines()
        .map(|l| {
            format!(
                "{}\n",
                l.replace(",nsdelegate", "").replace("nsdelegate,", "")
            )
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

//! The census on a host (ADR-007, D2 and D9): every capability-gated form
//! fails inside the sandbox (`capability_gated_calls_fail`), and every
//! `NotImplemented` entry answers ENOSYS with and without the filter
//! (`not_implemented_entries_return_enosys`).

use crate::census::{CENSUS, Form, Probe, Verdict, entry, gated_forms};
use crate::support::gated::{HOST_MNTNS_VAR, has};
use crate::support::probe::XATTR_DIR_VAR;
use crate::support::{self, TempDir, ids, report, run_probe, run_probe_host};

/// What one gated form showed.
#[derive(Debug, PartialEq, Eq)]
pub enum CapOutcome {
    /// The kernel refused it: EPERM or the errno the census names.
    Refused,
    /// The host kernel lacks the syscall, listed as `nosys-<name>`.
    Absent,
    /// The syscall was removed after the floor and answers ENOSYS.
    Removed,
    /// The host lacks what the call needs before its check (an RTC alarm
    /// device, listed as a host gap), or the kernel has no way to make the
    /// request the form stands for (another mount namespace before 6.11).
    Unreachable,
    /// The kernel skips the capability check, as the host's own unfiltered
    /// baseline shows: `removexattr` of `security.capability` under the
    /// BPF LSM before Linux 6.11 (#144 F4, ADR-045 D7).
    Unchecked,
}

/// The gap id of a host without an RTC alarm device: the alarm clocks
/// answer EOPNOTSUPP from `alarmtimer_get_rtcdev` before the capability
/// check (`alarm_timer_create` and `alarm_timer_nsleep` in 7.2; the
/// arm64 CI runners have no such device). `timerfd_create` checks the
/// capability first, so it stays a full probe everywhere.
pub const ALARM_RTC_GAP: &str = "alarm-rtc";

/// The forms behind the RTC check.
pub const ALARM_RTC_FORMS: [(&str, &str); 2] = [
    ("timer_create", "CLOCK_REALTIME_ALARM"),
    ("clock_nanosleep", "CLOCK_REALTIME_ALARM"),
];

/// Classifies a form that sits behind the RTC check, exact both ways:
/// EOPNOTSUPP must be listed as [`ALARM_RTC_GAP`], and a listed gap must
/// give EOPNOTSUPP. `None` for every other form.
pub fn classify_rtc(
    name: &str,
    form: &Form,
    got: i32,
    listed: bool,
) -> Option<Result<CapOutcome, String>> {
    if !ALARM_RTC_FORMS.contains(&(name, form.form)) {
        return None;
    }
    let at = format!("{name}:{}", form.form);
    Some(match (got == libc::EOPNOTSUPP, listed) {
        (true, true) => Ok(CapOutcome::Unreachable),
        (true, false) => Err(format!(
            "{at}: EOPNOTSUPP, so the host has no RTC alarm device and the check is not reached; \
             list {ALARM_RTC_GAP} in BONELI_SYS_HOST_GAPS"
        )),
        (false, true) => Err(format!(
            "{at}: {ALARM_RTC_GAP} is listed, but the call gave {got}, so the host has the device"
        )),
        (false, false) => return None,
    })
}

/// Classifies the errno `got` of `form` of the census entry `name`.
/// `listed` is whether `BONELI_SYS_HOST_GAPS` names `nosys-<name>`. Exact
/// both ways: ENOSYS must be listed (or the entry removed), and a listed
/// syscall must answer ENOSYS.
pub fn classify_cap(
    name: &str,
    form: &Form,
    removed_in: Option<(u32, u32)>,
    got: i32,
    listed: bool,
) -> Result<CapOutcome, String> {
    let at = format!("{name}:{}", form.form);
    if got == libc::ENOSYS {
        return match (removed_in, listed) {
            (Some(_), false) => Ok(CapOutcome::Removed),
            (Some((major, minor)), true) => Err(format!(
                "{at}: removed in {major}.{minor}, so nosys-{name} needs no listing"
            )),
            (None, true) => Ok(CapOutcome::Absent),
            (None, false) => Err(format!(
                "{at}: ENOSYS, so the host kernel lacks {name}; list nosys-{name} in \
                 BONELI_SYS_HOST_GAPS"
            )),
        };
    }
    if listed {
        return Err(format!(
            "{at}: nosys-{name} is listed in BONELI_SYS_HOST_GAPS, but the call gave {got}, \
             so the kernel has it"
        ));
    }
    if got == 0 {
        return Err(format!(
            "{at}: the call succeeded, so the check passed and the form acted"
        ));
    }
    if got == libc::EPERM || got == form.errno {
        Ok(CapOutcome::Refused)
    } else {
        Err(format!(
            "{at}: errno {got}, the census expects {} from {}",
            form.errno, form.returned_by
        ))
    }
}

#[test]
fn alarm_rtc_classification() {
    let form = Form {
        form: "CLOCK_REALTIME_ALARM",
        errno: libc::EPERM,
        returned_by: "alarm_timer_create",
    };
    let eopnotsupp = libc::EOPNOTSUPP;
    assert_eq!(
        classify_rtc("timer_create", &form, eopnotsupp, true),
        Some(Ok(CapOutcome::Unreachable))
    );
    assert!(matches!(
        classify_rtc("timer_create", &form, eopnotsupp, false),
        Some(Err(_))
    ));
    assert!(matches!(
        classify_rtc("clock_nanosleep", &form, libc::EPERM, true),
        Some(Err(_))
    ));
    // Unlisted and refused: the normal classification decides.
    assert_eq!(
        classify_rtc("timer_create", &form, libc::EPERM, false),
        None
    );
    // Only the two forms behind the RTC check: timerfd_create checks the
    // capability first.
    assert_eq!(
        classify_rtc("timerfd_create", &form, eopnotsupp, true),
        None
    );
    for (name, f) in ALARM_RTC_FORMS {
        assert!(
            crate::census::gated_forms()
                .iter()
                .any(|(n, g)| *n == name && g.form == f),
            "{name}:{f} is not a census form"
        );
    }
    assert!(crate::support::KNOWN_GAPS.contains(&ALARM_RTC_GAP));
}

#[test]
fn needs_cap_outcome_classification() {
    let form = Form {
        form: "f",
        errno: libc::EACCES,
        returned_by: "check",
    };
    let eperm = Form {
        form: "g",
        errno: libc::EPERM,
        returned_by: "check",
    };
    assert_eq!(
        classify_cap("n", &eperm, None, libc::EPERM, false),
        Ok(CapOutcome::Refused)
    );
    assert_eq!(
        classify_cap("n", &form, None, libc::EACCES, false),
        Ok(CapOutcome::Refused)
    );
    assert_eq!(
        classify_cap("n", &form, None, libc::EPERM, false),
        Ok(CapOutcome::Refused)
    );
    assert_eq!(
        classify_cap("n", &form, None, libc::ENOSYS, true),
        Ok(CapOutcome::Absent)
    );
    assert_eq!(
        classify_cap("n", &form, Some((6, 7)), libc::ENOSYS, false),
        Ok(CapOutcome::Removed)
    );
    // ENOSYS unlisted, listed but present, success, another errno, and a
    // removed entry that is listed.
    assert!(classify_cap("n", &form, None, libc::ENOSYS, false).is_err());
    assert!(classify_cap("n", &eperm, None, libc::EPERM, true).is_err());
    assert!(classify_cap("n", &form, None, 0, false).is_err());
    assert!(classify_cap("n", &form, None, libc::EINVAL, false).is_err());
    assert!(classify_cap("n", &form, Some((6, 7)), libc::ENOSYS, true).is_err());
    assert!(classify_cap("n", &form, Some((6, 7)), 0, false).is_err());
}

/// How the `statmount` and `listmount` forms look on this kernel. What they
/// test is a request for *another* mount namespace (the host's) from inside
/// the sandbox, refused for lack of `CAP_SYS_ADMIN` over its owner; the
/// request names it by the id `NS_GET_MNTNS_ID` gives (#144 F3, ADR-045
/// D4).
#[derive(Debug, PartialEq, Eq)]
pub enum Mntns {
    /// The ioctl gave the host's id (Linux 6.11 on): the forms carry it and
    /// keep the census values.
    Id(u64),
    /// ENOTTY, and both syscalls are listed as `nosys-` (6.1 to 6.7): they
    /// answer ENOSYS before the request is read.
    NoSyscalls,
    /// ENOTTY with both syscalls there (6.8 to 6.10): the request ends at
    /// `MNT_ID_REQ_SIZE_VER0` (24 bytes) with no `mnt_ns_id`, which came
    /// with the ioctl in 6.11 (`include/uapi/linux/mount.h`), so no request
    /// can name another namespace. The forms keep their 32-byte request,
    /// and `copy_mnt_id_req` hands it to `copy_struct_from_user`, which
    /// refuses non-zero bytes past 24 with E2BIG (`fs/namespace.c:4992` in
    /// v6.8, the file byte-identical in v6.9 and v6.10;
    /// `include/linux/uaccess.h:364`).
    NoNamespaceField,
}

/// What the probe gets instead of an id where the kernel has none: non-zero,
/// so the request's bytes past 24 are non-zero and 6.8 to 6.10 must refuse
/// them; the kernel never hands it out (ids count up from 2).
pub const NO_MNTNS_ID: u64 = u64::MAX;

impl Mntns {
    /// The value of [`HOST_MNTNS_VAR`].
    pub fn probe_value(&self) -> u64 {
        match self {
            Mntns::Id(n) => *n,
            Mntns::NoSyscalls | Mntns::NoNamespaceField => NO_MNTNS_ID,
        }
    }
}

/// Decides [`Mntns`] from `NS_GET_MNTNS_ID` (an id or an errno) and whether
/// `nosys-statmount` and `nosys-listmount` are listed. ENOTTY is `ns_ioctl`'s
/// `default:` (`fs/nsfs.c:210`–`211` in v6.8, `:146`–`147` in v6.10, measured
/// on 6.1). Every other answer is an error: another errno, one syscall
/// listed without the other (both came with 6.8), 0 (the kernel's ids start
/// at 2: `mnt_ns_seq` starts at 1 and is incremented before use, `fs/namespace.c:3877`,
/// `:3904` in 6.12) and the marker itself.
pub fn mntns_id_outcome(
    ioctl: Result<u64, i32>,
    statmount_listed: bool,
    listmount_listed: bool,
) -> Result<Mntns, String> {
    match ioctl {
        Ok(0) => Err("NS_GET_MNTNS_ID gave 0, which the kernel never hands out".to_string()),
        Ok(NO_MNTNS_ID) => Err(format!(
            "NS_GET_MNTNS_ID gave {NO_MNTNS_ID}, the probe's marker for no id"
        )),
        Ok(n) => Ok(Mntns::Id(n)),
        Err(libc::ENOTTY) => match (statmount_listed, listmount_listed) {
            (true, true) => Ok(Mntns::NoSyscalls),
            (false, false) => Ok(Mntns::NoNamespaceField),
            _ => Err(
                "NS_GET_MNTNS_ID: ENOTTY, and only one of nosys-statmount and nosys-listmount \
                 is listed; both syscalls came with Linux 6.8"
                    .to_string(),
            ),
        },
        Err(e) => Err(format!(
            "NS_GET_MNTNS_ID: errno {e}, neither an id nor ENOTTY"
        )),
    }
}

/// The forms that name another mount namespace.
pub const FOREIGN_MOUNT_FORMS: [(&str, &str); 2] = [
    ("statmount", "host-namespace"),
    ("listmount", "host-namespace"),
];

/// Classifies a form of [`FOREIGN_MOUNT_FORMS`] by [`Mntns`]; `None` for
/// every other form. With an id or without the syscalls the normal
/// classification decides; without the request field both forms must give
/// E2BIG, reported as unreachable, and anything else fails. Success is the
/// case that matters there: a kernel that took the marker as a namespace id
/// has a backported field and must be tested like 6.11.
pub fn foreign_mounts_outcome(
    mntns: &Mntns,
    name: &str,
    form: &Form,
    got: i32,
    listed: bool,
) -> Option<Result<CapOutcome, String>> {
    if !FOREIGN_MOUNT_FORMS.contains(&(name, form.form)) {
        return None;
    }
    let at = format!("{name}:{}", form.form);
    Some(match mntns {
        Mntns::Id(_) | Mntns::NoSyscalls => classify_cap(name, form, None, got, listed),
        Mntns::NoNamespaceField if got == libc::E2BIG && !listed => Ok(CapOutcome::Unreachable),
        Mntns::NoNamespaceField => Err(format!(
            "{at}: errno {got}; without NS_GET_MNTNS_ID the kernel has no mnt_ns_id field \
             and must refuse the request's bytes past 24 with E2BIG"
        )),
    })
}

/// The census check of the `security.capability` removal forms.
pub const CAP_REMOVEXATTR_CHECK: &str = "cap_inode_removexattr";

/// Classifies a removal of `security.capability` by the host's unfiltered
/// baseline: where the host checks (EPERM) the sandbox must refuse with
/// EPERM; where the host skips the check (ENODATA: the BPF LSM before 6.11,
/// whose default hook return makes `security_inode_removexattr` skip
/// `cap_inode_removexattr`, 6.1.192 `security/security.c:1427`–`1429`,
/// `include/linux/lsm_hook_defs.h:147`; fixed by 61df7b828204 in 6.11) the
/// sandbox must give ENODATA too. Every other pair fails (#144 F4,
/// ADR-045 D7).
pub fn removexattr_outcome(baseline: i32, got: i32) -> Result<CapOutcome, String> {
    match (baseline, got) {
        (libc::EPERM, libc::EPERM) => Ok(CapOutcome::Refused),
        (libc::ENODATA, libc::ENODATA) => Ok(CapOutcome::Unchecked),
        (libc::EPERM, _) => Err(format!(
            "errno {got}, but the host checks the capability (EPERM without the filter), \
             so the census's EPERM is required"
        )),
        (libc::ENODATA, _) => Err(format!(
            "errno {got}; the host skips the capability check (ENODATA without the filter), \
             so the sandbox must give ENODATA too"
        )),
        _ => Err(format!(
            "errno {got}, and the host gives {baseline} without the filter, neither EPERM nor \
             ENODATA"
        )),
    }
}

/// The host's unfiltered `removexattr("security.capability")` on a file the
/// test owns (`caps-xattr-baseline`).
fn caps_xattr_baseline() -> i32 {
    let dir = TempDir::new("caps-xattr");
    let dir_s = dir.path().to_str().expect("a UTF-8 temp dir");
    let p = run_probe_host("caps-xattr-baseline", &[(XATTR_DIR_VAR, dir_s)]);
    p.assert_ok();
    p.get("errno")
        .parse()
        .unwrap_or_else(|_| panic!("caps-xattr-baseline: {}", p.raw))
}

/// The host's mount namespace id (`NS_GET_MNTNS_ID` on
/// `/proc/self/ns/mnt`), or the errno; [`mntns_id_outcome`] decides.
fn host_mntns_id() -> Result<u64, i32> {
    use std::os::fd::AsRawFd;
    let ns = std::fs::File::open("/proc/self/ns/mnt").expect("open /proc/self/ns/mnt");
    let mut id: u64 = 0;
    // SAFETY: NS_GET_MNTNS_ID writes one u64 through the pointer, valid
    // for the call's duration.
    let rc = unsafe { libc::ioctl(ns.as_raw_fd(), libc::NS_GET_MNTNS_ID as _, &mut id) };
    if rc == 0 {
        Ok(id)
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

#[test]
#[ignore = "host: user namespaces, cgroup v2 delegation, seccomp filters"]
fn capability_gated_calls_fail() {
    let gaps = support::host_gaps();
    for e in CENSUS {
        if let Verdict::NeedsCap {
            probe: Probe::Unproven(why),
            check,
            cap,
            ..
        } = &e.verdict
            && has(e.name)
        {
            report(&format!(
                "capability_gated_calls_fail: {} unproven ({cap} in {check}): {why}",
                e.name
            ));
        }
    }
    let listed = |name: &str| gaps.contains(&format!("nosys-{name}"));
    let mntns = mntns_id_outcome(host_mntns_id(), listed("statmount"), listed("listmount"))
        .unwrap_or_else(|e| panic!("{e}"));
    let mntns_value = mntns.probe_value().to_string();
    let env = [(HOST_MNTNS_VAR, mntns_value.as_str())];
    // Where the host itself skips the capability check of removing
    // security.capability, the sandbox may show that and nothing else.
    let xattr_baseline = caps_xattr_baseline();
    let mut failures = Vec::new();
    let mut absent = std::collections::BTreeSet::new();
    let mut notes = std::collections::BTreeSet::new();
    for inside in [0, 999] {
        let p = run_probe("caps-gated", ids(inside, inside), &env);
        if p.status != boneli_sys::ExitStatus::Exited(0) {
            failures.push(format!("inside id {inside}: the probe failed:\n{}", p.raw));
            continue;
        }
        for (name, form) in gated_forms() {
            if !has(name) {
                continue;
            }
            let key = format!("cap:{name}:{}", form.form);
            let Some(value) = p.values.get(&key) else {
                failures.push(format!(
                    "inside id {inside}: {key} missing (the form killed the probe?)"
                ));
                continue;
            };
            let Ok(got) = value.parse::<i32>() else {
                failures.push(format!("inside id {inside}: {key}={value}"));
                continue;
            };
            let removed_in = match entry(name).map(|e| &e.verdict) {
                Some(Verdict::NeedsCap { removed_in, .. }) => *removed_in,
                _ => None,
            };
            let listed = listed(name);
            let at = format!("{name}:{}", form.form);
            let outcome = classify_rtc(name, form, got, gaps.contains(ALARM_RTC_GAP))
                .or_else(|| foreign_mounts_outcome(&mntns, name, form, got, listed))
                .unwrap_or_else(|| {
                    if form.returned_by == CAP_REMOVEXATTR_CHECK && !listed {
                        removexattr_outcome(xattr_baseline, got).map_err(|e| format!("{at}: {e}"))
                    } else {
                        classify_cap(name, form, removed_in, got, listed)
                    }
                });
            match outcome {
                Ok(CapOutcome::Unreachable) if FOREIGN_MOUNT_FORMS.contains(&(name, form.form)) => {
                    notes.insert(format!(
                        "{at} cannot name another mount namespace on this kernel \
                         (no mnt_ns_id before 6.11)"
                    ));
                }
                Ok(CapOutcome::Unreachable) => {
                    notes.insert(format!(
                        "{at} not reached (no RTC alarm device), listed as {ALARM_RTC_GAP}"
                    ));
                }
                Ok(CapOutcome::Unchecked) => {
                    notes.insert(format!(
                        "{at} not capability-checked by this kernel (BPF LSM before 6.11)"
                    ));
                }
                Ok(CapOutcome::Absent) => {
                    absent.insert(name);
                }
                Ok(_) => {}
                Err(e) => failures.push(format!("inside id {inside}: {e}")),
            }
        }
    }
    for note in notes {
        report(&format!("capability_gated_calls_fail: {note}"));
    }
    for name in absent {
        report(&format!(
            "capability_gated_calls_fail: {name} absent from the host kernel, listed as nosys-{name}"
        ));
    }
    // A listed nosys- id must name a gated entry this architecture has.
    for gap in &gaps {
        if let Some(name) = gap.strip_prefix("nosys-")
            && !gated_forms().iter().any(|(n, _)| *n == name && has(n))
        {
            failures.push(format!(
                "{gap}: no gated form of {name} runs on this architecture"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
#[ignore = "host: user namespaces, cgroup v2 delegation, seccomp filters"]
fn not_implemented_entries_return_enosys() {
    let enosys = libc::ENOSYS.to_string();
    let baseline = run_probe_host("nosys", &[]);
    baseline.assert_ok();
    let names: Vec<&str> = CENSUS
        .iter()
        .filter(|e| matches!(e.verdict, Verdict::NotImplemented) && has(e.name))
        .map(|e| e.name)
        .collect();
    assert!(!names.is_empty());
    let mut failures = Vec::new();
    for inside in [0, 999] {
        let p = run_probe("nosys", ids(inside, inside), &[]);
        p.assert_ok();
        for name in &names {
            let key = format!("nosys:{name}");
            for (run, probe) in [("host", &baseline), ("sandbox", &p)] {
                if probe.get(&key) != enosys {
                    failures.push(format!(
                        "inside id {inside}, {run}: {name} gave {}",
                        probe.get(&key)
                    ));
                }
            }
        }
    }
    report(&format!(
        "not_implemented_entries_return_enosys: {} entries on this architecture",
        names.len()
    ));
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn mntns_id_requirement() {
    let enotty = Err(libc::ENOTTY);
    assert_eq!(mntns_id_outcome(Ok(7), false, false), Ok(Mntns::Id(7)));
    assert_eq!(mntns_id_outcome(enotty, true, true), Ok(Mntns::NoSyscalls));
    assert_eq!(
        mntns_id_outcome(enotty, false, false),
        Ok(Mntns::NoNamespaceField)
    );
    // Both syscalls came with 6.8: one listed without the other is no
    // kernel.
    assert!(mntns_id_outcome(enotty, true, false).is_err());
    assert!(mntns_id_outcome(enotty, false, true).is_err());
    for e in [libc::EBADF, libc::EPERM, libc::EINVAL] {
        assert!(mntns_id_outcome(Err(e), true, true).is_err(), "{e}");
        assert!(mntns_id_outcome(Err(e), false, false).is_err(), "{e}");
    }
    // The kernel never hands out 0, and u64::MAX is the marker.
    assert!(mntns_id_outcome(Ok(0), false, false).is_err());
    assert!(mntns_id_outcome(Ok(NO_MNTNS_ID), false, false).is_err());
    assert_eq!(Mntns::Id(7).probe_value(), 7);
    assert_eq!(Mntns::NoSyscalls.probe_value(), NO_MNTNS_ID);
    assert_eq!(Mntns::NoNamespaceField.probe_value(), NO_MNTNS_ID);
    assert_eq!(NO_MNTNS_ID, u64::MAX);
}

#[test]
fn foreign_mounts_outcome_table() {
    let (sm, lm) = (foreign_form("statmount"), foreign_form("listmount"));
    let (eperm, enoent, e2big, enosys) = (libc::EPERM, libc::ENOENT, libc::E2BIG, libc::ENOSYS);
    let id = Mntns::Id(7);
    assert_eq!(
        foreign_mounts_outcome(&id, "statmount", sm, eperm, false),
        Some(Ok(CapOutcome::Refused))
    );
    assert_eq!(
        foreign_mounts_outcome(&id, "listmount", lm, enoent, false),
        Some(Ok(CapOutcome::Refused))
    );
    assert!(matches!(
        foreign_mounts_outcome(&id, "statmount", sm, e2big, false),
        Some(Err(_))
    ));
    assert!(matches!(
        foreign_mounts_outcome(&id, "listmount", lm, e2big, false),
        Some(Err(_))
    ));
    let nosys = Mntns::NoSyscalls;
    assert_eq!(
        foreign_mounts_outcome(&nosys, "statmount", sm, enosys, true),
        Some(Ok(CapOutcome::Absent))
    );
    assert_eq!(
        foreign_mounts_outcome(&nosys, "listmount", lm, enosys, true),
        Some(Ok(CapOutcome::Absent))
    );
    assert!(matches!(
        foreign_mounts_outcome(&nosys, "statmount", sm, eperm, true),
        Some(Err(_))
    ));
    let field = Mntns::NoNamespaceField;
    for (name, form) in [("statmount", sm), ("listmount", lm)] {
        assert_eq!(
            foreign_mounts_outcome(&field, name, form, e2big, false),
            Some(Ok(CapOutcome::Unreachable)),
            "{name}"
        );
        // Success matters most: a 6.8-to-6.10 kernel that took the marker
        // as a namespace id has the field and must be tested like 6.11.
        for got in [eperm, enoent, enosys, libc::EINVAL, 0] {
            assert!(
                matches!(
                    foreign_mounts_outcome(&field, name, form, got, false),
                    Some(Err(_))
                ),
                "{name}: {got}"
            );
        }
    }
    // Every other form goes to the normal classification.
    let other = Form {
        form: "f",
        errno: eperm,
        returned_by: "check",
    };
    assert_eq!(
        foreign_mounts_outcome(&field, "mount_setattr", &other, e2big, false),
        None
    );
    assert_eq!(
        foreign_mounts_outcome(&field, "statmount", &other, e2big, false),
        None
    );
    for (name, f) in FOREIGN_MOUNT_FORMS {
        assert!(
            crate::census::gated_forms()
                .iter()
                .any(|(n, g)| *n == name && g.form == f),
            "{name}:{f} is not a census form"
        );
    }
}

/// The census form of `statmount` or `listmount`.
fn foreign_form(name: &str) -> &'static Form {
    crate::census::gated_forms()
        .into_iter()
        .find(|(n, g)| *n == name && g.form == "host-namespace")
        .map(|(_, f)| f)
        .unwrap_or_else(|| panic!("no {name}:host-namespace form"))
}

#[test]
fn removexattr_cap_outcome() {
    let (eperm, enodata) = (libc::EPERM, libc::ENODATA);
    assert_eq!(removexattr_outcome(eperm, eperm), Ok(CapOutcome::Refused));
    assert_eq!(
        removexattr_outcome(enodata, enodata),
        Ok(CapOutcome::Unchecked)
    );
    // (EPERM, ENODATA) matters most: the sandbox lost a check the host has.
    for (baseline, got) in [
        (enodata, eperm),
        (eperm, enodata),
        (eperm, 0),
        (libc::EOPNOTSUPP, libc::EOPNOTSUPP),
        (0, 0),
    ] {
        assert!(
            removexattr_outcome(baseline, got).is_err(),
            "({baseline}, {got})"
        );
    }
    // The forms it decides are exactly the census forms behind
    // cap_inode_removexattr, all with EPERM.
    let forms: Vec<&str> = crate::census::gated_forms()
        .iter()
        .filter(|(_, f)| f.returned_by == CAP_REMOVEXATTR_CHECK)
        .map(|(n, f)| {
            assert_eq!(f.errno, eperm, "{n}");
            *n
        })
        .collect();
    assert_eq!(
        forms,
        [
            "removexattr",
            "lremovexattr",
            "fremovexattr",
            "removexattrat"
        ]
    );
}

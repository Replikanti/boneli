//! The preflight over fixture trees (ADR-042, D9): every rule of the
//! module, group, binfmt, nsdelegate and Yama checks, and the overrides.

use super::*;
use std::cell::RefCell;
use std::ffi::OsStr;
use std::os::unix::fs::symlink;
use std::sync::atomic::{AtomicU32, Ordering};

const RELEASE: &str = "6.1.0-test";

const WITH_NSDELEGATE: &str = "46 1 0:37 /root / rw,relatime shared:1 - btrfs /dev/vda3 rw\n\
     30 46 0:26 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot\n";

/// The eight modules of the fixture's tree: two classifiers by alias, one
/// by its path in `modules.dep` alone, three out of tree outside
/// `net/sched` (6.1 asks for `cls_<kind>` by name), one with `-` in its
/// file name and one with a `.` before `.ko` (kmod names a module by its
/// file name up to the first `.`), one module a plain `cls-` alias names,
/// and one binfmt handler.
const WANTED: [&str; 8] = [
    "binfmt_aout",
    "cls_basic",
    "cls_fw",
    "cls_qq",
    "cls_u32",
    "cls_x",
    "cls_zz",
    "yy_driver",
];

/// The inodes of the initial user, PID and mount namespaces (the last one
/// fixed only since 6.17).
const USER_INIT: u64 = 0xEFFF_FFFD;
const PID_INIT: u64 = 0xEFFF_FFFC;
const MNT_INIT: u64 = 0xEFFF_FFF8;

/// An inode of a namespace created later.
const OTHER: u64 = 4_026_532_307;

fn ok() -> Result<(), Vec<Missing>> {
    Ok(())
}

fn lacking() -> Result<(), Vec<Missing>> {
    Err(vec![Missing::Cgroup2Missing])
}

/// Yama's scope in the fixture's procfs.
const YAMA: &str = "proc/sys/kernel/yama/ptrace_scope";

/// The fixture's `/proc/filesystems`, as the kernel prints it: `nodev` and a
/// tab for a type without `FS_REQUIRES_DEV`, a tab alone for one with it.
/// `zfs` and `ubifs` register without it; `zonefsx` is in no kernel.
const FILESYSTEMS: &str = "nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tcgroup2\n\
     nodev\tdevtmpfs\nnodev\tramfs\nnodev\thugetlbfs\n\text3\n\text2\n\text4\n\
     nodev\toverlay\nnodev\tecryptfs\nnodev\taufs\nnodev\tshiftfs\nnodev\tfuse\n\
     \tfuseblk\nnodev\tfusectl\nnodev\tnfs\nnodev\tnfs4\nnodev\tcifs\nnodev\tsmb3\n\
     nodev\t9p\nnodev\tvirtiofs\nnodev\tceph\nnodev\tpvfs2\nnodev\tzfs\nnodev\tubifs\n\
     \txfs\n\tbtrfs\n\tf2fs\n\tvfat\n\tudf\n\tsquashfs\n\tzonefs\n";

/// A host tree: a procfs with a runner of uid and gid 1000 and no other
/// group, cgroup2 with nsdelegate, modules not disabled, a module tree of
/// [`RELEASE`] that names [`WANTED`], an empty binfmt_misc, Yama's scope at
/// 1, [`FILESYSTEMS`], and two empty kmod directories (`etc`, `usr`) with a
/// missing one between them.
struct Fixture(PathBuf);

impl Fixture {
    fn new(tag: &str) -> Fixture {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let exe = std::env::current_exe().expect("current_exe");
        let dir = exe
            .parent()
            .expect("its directory")
            .canonicalize()
            .expect("resolve it")
            .join(format!(
                "bslp-{tag}-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("mkdir");
        let f = Fixture(dir);
        f.status(1000, 1000, "1000");
        f.write("proc/self/mountinfo", WITH_NSDELEGATE);
        f.write("proc/1/mountinfo", WITH_NSDELEGATE);
        for (kind, ino) in [("user", USER_INIT), ("pid", PID_INIT), ("mnt", MNT_INIT)] {
            f.ns(kind, &format!("{kind}:[{ino}]"));
        }
        f.write("proc/sys/kernel/modules_disabled", "0\n");
        f.write("proc/sys/kernel/osrelease", format!("{RELEASE}\n"));
        f.write(
            &format!("modules/{RELEASE}/modules.alias"),
            "alias net-cls-u32 cls_u32\nalias net-cls-basic cls_basic\n\
             alias fs-binfmt_misc binfmt_misc\nalias binfmt-0064 binfmt_aout\n\
             alias net-pf-2-proto-132 sctp\nalias cls-yy yy-driver\nalias clsx-nope nope\n",
        );
        f.write(
            &format!("modules/{RELEASE}/modules.dep"),
            "kernel/net/sched/cls_u32.ko.xz:\nkernel/net/sched/cls_basic.ko.xz:\n\
             kernel/net/sched/cls_fw.ko: kernel/net/sched/sch_x.ko\n\
             kernel/net/sched/sch_x.ko:\nkernel/fs/binfmt_misc.ko.xz:\n\
             updates/dkms/cls_x.ko.zst:\nkernel/foo/notcls_y.ko:\nupdates/dkms/cls-zz.ko.xz:\n\
             updates/dkms/cls_qq.v2.ko.xz:\n",
        );
        f.write("proc/sys/fs/binfmt_misc/status", "enabled\n");
        f.write("proc/sys/fs/binfmt_misc/register", "");
        f.write(YAMA, "1\n");
        f.write("proc/filesystems", FILESYSTEMS);
        fs::create_dir_all(f.path("etc")).expect("mkdir etc");
        fs::create_dir_all(f.path("usr")).expect("mkdir usr");
        f
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    fn write(&self, rel: &str, content: impl AsRef<[u8]>) {
        let path = self.path(rel);
        fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir -p");
        fs::write(&path, content).expect("write");
    }

    /// The runner's `self/ns/<kind>` link, reading `target`.
    fn ns(&self, kind: &str, target: &str) {
        let link = self.path(&format!("proc/self/ns/{kind}"));
        fs::create_dir_all(link.parent().expect("a parent")).expect("mkdir -p");
        let _ = fs::remove_file(&link);
        symlink(target, &link).expect("symlink");
    }

    /// The runner's `self/status`: its uid, gid and `Groups:` line.
    fn status(&self, uid: u32, gid: u32, groups: &str) {
        self.write(
            "proc/self/status",
            format!(
                "Name:\ttest\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n\
                 Gid:\t{gid}\t{gid}\t{gid}\t{gid}\nGroups:\t{groups} \n"
            ),
        );
    }

    fn sources(&self) -> Sources {
        Sources {
            proc: self.path("proc"),
            modprobe: vec![self.path("etc"), self.path("run"), self.path("usr")],
            modules: vec![self.path("modules"), self.path("usr-modules")],
            features: ok,
            sys: self.path("sys"),
            probe: fixture_probe,
            stat: fixture_stat,
            mark: fixture_mark,
            fs_id: fixture_fs_id,
            canonical: fixture_canonical,
            lower_proof: fixture_lower_proof,
        }
    }

    /// Every module of [`WANTED`] kept out by a file in `etc`.
    fn cover_all(&self) {
        let lines: String = WANTED
            .iter()
            .map(|m| format!("install {m} /bin/false\n"))
            .collect();
        self.write("etc/boneli.conf", &lines);
    }

    fn modules(&self) -> Result<(), HostGap> {
        modules(&self.sources())
    }

    fn uncovered(&self) -> Vec<String> {
        match self.modules() {
            Ok(()) => vec![],
            Err(HostGap::ModuleAutoload { modules }) => modules,
            Err(other) => panic!("not a module list: {other}"),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn all(names: &[&str]) -> Vec<String> {
    names.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn preflight_modprobe_rules() {
    let f = Fixture::new("modprobe");
    // Nothing keeps any module out: every one is named, with the exact
    // lines that would, and the override.
    assert_eq!(f.uncovered(), all(&WANTED));
    let text = f.modules().expect_err("refused").to_string();
    for m in WANTED {
        assert!(
            text.contains(&format!("\ninstall {m} /bin/false")),
            "{text}"
        );
    }
    assert!(
        text.contains("HostOverrides::allow_module_autoload"),
        "{text}"
    );
    assert!(text.contains("kernel.modules_disabled=1"), "{text}");
    // Aliases of other families and modules outside net/sched/cls_ are not
    // the check's.
    assert!(
        !text.contains("sctp")
            && !text.contains("sch_x")
            && !text.contains("binfmt_misc")
            && !text.contains("notcls")
            && !text.contains("nope")
    );

    // Tabs, trailing blanks, a continuation and `-` for `_` parse like kmod.
    f.write(
        "etc/a.conf",
        "# comment\n\ninstall\tcls_u32\t/bin/false  \ninstall cls-basic \\\n /usr/bin/true\n\
         install   cls_fw   /usr/bin/false\ninstall binfmt-aout /bin/true\ninstall cls_x /bin/false\n\
         install cls-zz /bin/false\ninstall yy_driver /bin/false\ninstall cls_qq /bin/false",
    );
    assert_eq!(f.uncovered(), Vec::<String>::new());
    assert_eq!(f.modules(), Ok(()));

    // A command beside the no-op, and a command name kmod does not know.
    f.write(
        "etc/a.conf",
        "install cls_u32 /bin/false; modprobe --ignore-install cls_u32\n\
         INSTALL cls_basic /bin/false\ninstall cls_fw /bin/false --now\n\
         install binfmt_aout\n",
    );
    assert_eq!(f.uncovered(), all(&WANTED));

    // `blacklist` alone does not count.
    f.write(
        "etc/a.conf",
        "blacklist cls_u32\nblacklist cls_basic\nblacklist cls_fw\nblacklist binfmt_aout\n",
    );
    assert_eq!(f.uncovered(), all(&WANTED));
    fs::remove_file(f.path("etc/a.conf")).expect("rm");

    // Only *.conf counts, not hidden, not a directory.
    f.cover_all();
    let cover = fs::read_to_string(f.path("etc/boneli.conf")).expect("read");
    fs::rename(f.path("etc/boneli.conf"), f.path("etc/boneli.conf.bak")).expect("mv");
    f.write("etc/.hidden.conf", &cover);
    fs::create_dir(f.path("etc/dir.conf")).expect("mkdir");
    f.write("etc/boneli.alias", &cover);
    assert_eq!(f.uncovered(), all(&WANTED));

    // A file in a later directory counts, unless one of the same name in
    // an earlier directory overrides it: an empty one, or a link to
    // /dev/null.
    f.write("usr/boneli.conf", &cover);
    assert_eq!(f.modules(), Ok(()));
    f.write("etc/boneli.conf", "");
    assert_eq!(f.uncovered(), all(&WANTED));
    fs::remove_file(f.path("etc/boneli.conf")).expect("rm");
    symlink("/dev/null", f.path("etc/boneli.conf")).expect("symlink");
    assert_eq!(f.uncovered(), all(&WANTED));
    fs::remove_file(f.path("etc/boneli.conf")).expect("rm");
    assert_eq!(f.modules(), Ok(()));

    // kmod takes the first line that matches, in the order of the sorted
    // file names across directories: `a` in usr before `boneli` in usr.
    f.write(
        "usr/a.conf",
        "install cls_u3* /sbin/modprobe --ignore-install cls_u32\n",
    );
    assert_eq!(f.uncovered(), all(&["cls_u32"]));
    // A glob that keeps them out counts for every module it matches.
    f.write(
        "usr/a.conf",
        "install cls_* /usr/bin/true\ninstall binfmt-* /bin/false\ninstall yy-* /bin/false\n",
    );
    fs::remove_file(f.path("usr/boneli.conf")).expect("rm");
    assert_eq!(f.modules(), Ok(()));
    // A pattern the parser cannot decide is a match that does not keep the
    // module out, also when a later line would, and a line kmod refuses as
    // a syntax error is skipped.
    f.write(
        "usr/a.conf",
        "install cls_u[[=3=] /bin/false\ninstall cls_[basic /bin/false\n\
         install cls_basic] /bin/false\ninstall cls_[bf][aw]* /bin/false\n\
         install cls_u32 /bin/false\n",
    );
    assert_eq!(
        f.uncovered(),
        all(&[
            "binfmt_aout",
            "cls_qq",
            "cls_u32",
            "cls_x",
            "cls_zz",
            "yy_driver"
        ])
    );

    // An unreadable file refuses, it does not pass.
    if !running_as_root() {
        f.cover_all();
        f.write("usr/locked.conf", "");
        fs::set_permissions(f.path("usr/locked.conf"), fs::Permissions::from_mode(0o000))
            .expect("chmod");
        match f.modules() {
            Err(HostGap::ModuleCheck { why }) => assert!(why.contains("locked.conf"), "{why}"),
            other => panic!("an unreadable file: {other:?}"),
        }
    }
}

fn running_as_root() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| status_id(&s, "Uid:", 1).ok())
        == Some(0)
}

#[test]
fn preflight_module_switches() {
    let f = Fixture::new("switch");
    // modules_disabled: 1 passes, also without a newline; 0 falls through.
    f.write("proc/sys/kernel/modules_disabled", "1\n");
    assert_eq!(f.modules(), Ok(()));
    f.write("proc/sys/kernel/modules_disabled", "1");
    assert_eq!(f.modules(), Ok(()));
    f.write("proc/sys/kernel/modules_disabled", "0");
    assert_eq!(f.uncovered(), all(&WANTED));
    // Anything else cannot be read as either.
    for odd in ["", "2\n", " 1\n", "1\n\n"] {
        f.write("proc/sys/kernel/modules_disabled", odd);
        assert!(
            matches!(f.modules(), Err(HostGap::ModuleCheck { .. })),
            "{odd:?}"
        );
    }
    // A kernel without module support has no such file.
    fs::remove_file(f.path("proc/sys/kernel/modules_disabled")).expect("rm");
    assert_eq!(f.modules(), Ok(()));
    f.write("proc/sys/kernel/modules_disabled", "0\n");

    // No module tree of the running release, while modules are enabled:
    // the host's tree may be one this runner cannot see, so refused.
    f.write("proc/sys/kernel/osrelease", "6.1.0-other\n");
    match f.modules() {
        Err(HostGap::ModuleCheck { why }) => {
            assert!(why.contains("no module tree of 6.1.0-other"), "{why}")
        }
        other => panic!("no tree: {other:?}"),
    }
    // A tree without any classifier or binfmt module: nothing to keep out.
    let empty = f.path("modules/6.1.0-other");
    fs::create_dir_all(&empty).expect("mkdir");
    fs::write(
        empty.join("modules.alias"),
        "alias net-pf-2-proto-132 sctp\n",
    )
    .expect("write");
    fs::write(empty.join("modules.dep"), "kernel/net/sched/sch_x.ko:\n").expect("write");
    assert_eq!(f.modules(), Ok(()));
    // A release that is no single path component is not looked up.
    for odd in ["", "..\n", "a/b\n"] {
        f.write("proc/sys/kernel/osrelease", odd);
        assert!(
            matches!(f.modules(), Err(HostGap::ModuleCheck { .. })),
            "{odd:?}"
        );
    }
    f.write("proc/sys/kernel/osrelease", format!("{RELEASE}\n"));

    // A tree in the second base counts as well, and the same tree reached
    // through both bases is read once.
    let second = f.path(&format!("usr-modules/{RELEASE}"));
    fs::create_dir_all(&second).expect("mkdir");
    fs::write(
        second.join("modules.alias"),
        "alias net-cls-route cls_route\n",
    )
    .expect("write");
    fs::write(second.join("modules.dep"), "").expect("write");
    let mut more = all(&WANTED);
    more.push(String::from("cls_route"));
    more.sort();
    assert_eq!(f.uncovered(), more);
    fs::remove_dir_all(f.path("usr-modules")).expect("rm");
    symlink(f.path("modules"), f.path("usr-modules")).expect("symlink");
    assert_eq!(f.uncovered(), all(&WANTED));

    // A tree that is no directory refuses.
    fs::remove_file(f.path("usr-modules")).expect("rm");
    fs::create_dir(f.path("usr-modules")).expect("mkdir");
    fs::write(f.path(&format!("usr-modules/{RELEASE}")), "").expect("write");
    assert!(matches!(f.modules(), Err(HostGap::ModuleCheck { .. })));
    fs::remove_dir_all(f.path("usr-modules")).expect("rm");
    // A tree whose lists cannot be read refuses.
    fs::remove_file(f.path(&format!("modules/{RELEASE}/modules.dep"))).expect("rm");
    match f.modules() {
        Err(HostGap::ModuleCheck { why }) => assert!(why.contains("modules.dep"), "{why}"),
        other => panic!("a missing modules.dep: {other:?}"),
    }
}

#[test]
fn preflight_groups() {
    let f = Fixture::new("groups");
    let proc = f.path("proc");
    for fine in ["", "1000"] {
        f.status(1000, 1000, fine);
        assert_eq!(groups(&proc), Ok(()), "{fine:?}");
    }
    f.status(1000, 1000, "10 18 1000 968");
    let why = match groups(&proc) {
        Err(HostGap::SupplementaryGroups { why }) => why,
        other => panic!("supplementary groups: {other:?}"),
    };
    assert!(
        why.contains("10, 18, 968") && why.contains("gid 1000"),
        "{why}"
    );
    let text = groups(&proc).expect_err("refused").to_string();
    assert!(
        text.contains("HostOverrides::allow_supplementary_groups"),
        "{text}"
    );
    // The effective gid is the one that counts.
    f.write("proc/self/status", "Gid:\t1000\t5\t5\t5\nGroups:\t5 \n");
    assert_eq!(groups(&proc), Ok(()));
    // What cannot be read refuses.
    for odd in [
        "Gid:\t1000\t1000\t1000\t1000\n",
        "Groups:\t\n",
        "Gid:\t1\t1\nGroups:\tx \n",
    ] {
        f.write("proc/self/status", odd);
        assert!(groups(&proc).is_err(), "{odd:?}");
    }
    fs::remove_file(f.path("proc/self/status")).expect("rm");
    assert!(groups(&proc).is_err());
}

#[test]
fn preflight_binfmt() {
    let f = Fixture::new("binfmt");
    let proc = f.path("proc");
    let interpreter = f.path("qemu");
    fs::write(&interpreter, "").expect("write");
    let uid = fs::metadata(&interpreter).expect("stat").uid();
    let entry = |enabled: &str, flags: &str| {
        format!(
            "{enabled}\ninterpreter {}\nflags: {flags}\noffset 0\nmagic 7f454c46\n",
            interpreter.display()
        )
    };
    // No entries.
    f.status(uid, 1000, "");
    assert_eq!(binfmt(&proc), Ok(()));
    // An entry with F whose interpreter the runner owns.
    f.write("proc/sys/fs/binfmt_misc/qemu-x", entry("enabled", "POCF"));
    let why = match binfmt(&proc) {
        Err(HostGap::BinfmtInterpreter { why }) => why,
        other => panic!("an owned interpreter: {other:?}"),
    };
    assert!(
        why.contains("qemu-x") && why.contains("owned by the runner"),
        "{why}"
    );
    let text = binfmt(&proc).expect_err("refused").to_string();
    assert!(
        text.contains("HostOverrides::allow_binfmt_interpreters"),
        "{text}"
    );
    // Without F, disabled, or all of binfmt_misc disabled: not a gap.
    f.write("proc/sys/fs/binfmt_misc/qemu-x", entry("enabled", "POC"));
    assert_eq!(binfmt(&proc), Ok(()));
    f.write("proc/sys/fs/binfmt_misc/qemu-x", entry("disabled", "F"));
    assert_eq!(binfmt(&proc), Ok(()));
    f.write("proc/sys/fs/binfmt_misc/qemu-x", entry("enabled", "F"));
    f.write("proc/sys/fs/binfmt_misc/status", "disabled\n");
    assert_eq!(binfmt(&proc), Ok(()));
    f.write("proc/sys/fs/binfmt_misc/status", "enabled\n");
    // Another owner: only the mode counts.
    f.status(uid.wrapping_add(1), 1000, "");
    for (mode, fine) in [
        (0o755, true),
        (0o4755, true),
        (0o775, false),
        (0o757, false),
    ] {
        fs::set_permissions(&interpreter, fs::Permissions::from_mode(mode)).expect("chmod");
        assert_eq!(binfmt(&proc).is_ok(), fine, "{mode:o}");
    }
    fs::set_permissions(&interpreter, fs::Permissions::from_mode(0o755)).expect("chmod");
    // An interpreter that is gone, or no interpreter line.
    fs::rename(&interpreter, f.path("qemu.old")).expect("mv");
    assert!(binfmt(&proc).is_err());
    f.write("proc/sys/fs/binfmt_misc/qemu-x", "enabled\nflags: F\n");
    assert!(binfmt(&proc).is_err());
    fs::remove_file(f.path("proc/sys/fs/binfmt_misc/qemu-x")).expect("rm");
    assert_eq!(binfmt(&proc), Ok(()));
    // Not mounted: what is registered cannot be read, and the refusal
    // says how to mount it.
    fs::remove_file(f.path("proc/sys/fs/binfmt_misc/status")).expect("rm");
    fs::remove_file(f.path("proc/sys/fs/binfmt_misc/register")).expect("rm");
    let why = match binfmt(&proc) {
        Err(HostGap::BinfmtInterpreter { why }) => why,
        other => panic!("not mounted: {other:?}"),
    };
    assert!(
        why.contains("not mounted") && why.contains("mount -t binfmt_misc"),
        "{why}"
    );
    // No binfmt_misc at all.
    fs::remove_dir_all(f.path("proc/sys/fs/binfmt_misc")).expect("rm");
    assert_eq!(binfmt(&proc), Ok(()));
}

/// The text of the gap the Yama check found.
fn yama_why(found: Result<(), HostGap>) -> String {
    match found {
        Err(HostGap::YamaPtraceScope { why }) => why,
        other => panic!("not a Yama gap: {other:?}"),
    }
}

/// Yama's scope (ADR-060, D1 and D2): of the kernel's four values 1, 2 and
/// 3 pass, also without a newline, and 0 refuses; no Yama refuses with its
/// own text (measured to be scope 0), and so does a path that cannot be
/// read. The check is one of `check`'s, on `Sources::proc`.
#[test]
fn preflight_yama_scope() {
    let f = Fixture::new("yama");
    f.cover_all();
    let proc = f.path("proc");
    for fine in ["1\n", "2\n", "3\n", "1"] {
        f.write(YAMA, fine);
        assert_eq!(ptrace_scope(&proc), Ok(()), "{fine:?}");
        assert_eq!(
            check(&f.sources(), HostOverrides::default()),
            Ok(vec![]),
            "{fine:?}"
        );
    }
    f.write(YAMA, "0\n");
    assert_eq!(
        yama_why(ptrace_scope(&proc)),
        "kernel.yama.ptrace_scope is 0"
    );
    let refused = check(&f.sources(), HostOverrides::default()).expect_err("refused");
    let ids: Vec<&str> = refused.iter().map(HostGap::id).collect();
    assert_eq!(ids, ["yama-ptrace-scope"]);
    let text = render(&refused);
    assert!(
        text.contains("kernel.yama.ptrace_scope is 0")
            && text.contains("sysctl -w kernel.yama.ptrace_scope=1")
            && text.contains("/etc/sysctl.d")
            && text.contains("lsm=")
            && text.contains("HostOverrides::allow_yama_ptrace_scope"),
        "{text}"
    );
    assert_eq!(
        refused[0].override_name(),
        Some("HostOverrides::allow_yama_ptrace_scope")
    );

    // No Yama: no directory of its own in the procfs.
    fs::remove_dir_all(f.path("proc/sys/kernel/yama")).expect("rm");
    let why = yama_why(ptrace_scope(&proc));
    assert!(
        why.contains("does not exist")
            && why.contains("not built into this kernel or not enabled")
            && why.contains("lsm="),
        "{why}"
    );
    assert_eq!(
        check(&f.sources(), HostOverrides::default()).expect_err("refused")[0].id(),
        "yama-ptrace-scope"
    );
    // A directory at the path refuses as unreadable, also as root.
    fs::create_dir_all(f.path(YAMA)).expect("mkdir");
    let why = yama_why(ptrace_scope(&proc));
    assert!(why.contains("cannot be read"), "{why}");
    fs::remove_dir(f.path(YAMA)).expect("rmdir");
    // A file the runner may not read refuses.
    if !running_as_root() {
        f.write(YAMA, "1\n");
        fs::set_permissions(f.path(YAMA), fs::Permissions::from_mode(0o000)).expect("chmod");
        let why = yama_why(ptrace_scope(&proc));
        assert!(why.contains("cannot be read"), "{why}");
    }
}

/// Anything but the four strings the kernel prints cannot be told and
/// refuses, its value escaped in the text: the check neither trims nor
/// parses (ADR-060, D2). Bytes that are not UTF-8 cannot be read.
#[test]
fn preflight_yama_scope_malformed() {
    let f = Fixture::new("yama-odd");
    let proc = f.path("proc");
    for odd in [
        "",
        "\n",
        "4\n",
        "-1\n",
        "+1\n",
        "01\n",
        " 1\n",
        "1 \n",
        "1\t\n",
        "1\r\n",
        "1\n\n",
        "0x1\n",
        "\u{ff11}\n",
        "\u{661}\n",
        "1\u{200b}\n",
    ] {
        f.write(YAMA, odd);
        let why = yama_why(ptrace_scope(&proc));
        let value = odd.strip_suffix('\n').unwrap_or(odd);
        assert!(
            why.contains("cannot be told") && why.contains(&format!("reads {value:?},")),
            "{odd:?}: {why}"
        );
    }
    // The zero-width space shows as an escape, not as nothing.
    f.write(YAMA, "1\u{200b}\n");
    let why = yama_why(ptrace_scope(&proc));
    assert!(why.contains("\"1\\u{200b}\""), "{why}");
    fs::write(f.path(YAMA), b"\xff\n").expect("write");
    let why = yama_why(ptrace_scope(&proc));
    assert!(why.contains("cannot be read"), "{why}");
}

/// The Yama override lets this gap through and nothing else, reports it
/// once with its name, and reports nothing where it is not needed; no
/// other override lets the gap through.
#[test]
fn preflight_yama_override_is_reported() {
    let f = Fixture::new("yama-override");
    f.cover_all();
    f.write(YAMA, "0\n");
    let over = HostOverrides {
        allow_yama_ptrace_scope: true,
        ..HostOverrides::default()
    };
    let overridden = check(&f.sources(), over).expect("overridden");
    assert_eq!(overridden.len(), 1, "{overridden:?}");
    let Overridden::Host(gap) = &overridden[0] else {
        panic!("not a preflight gap: {}", overridden[0]);
    };
    assert_eq!(gap.id(), "yama-ptrace-scope");
    assert_eq!(
        gap.override_name(),
        Some("HostOverrides::allow_yama_ptrace_scope")
    );
    let said = overridden[0].to_string();
    assert!(
        said.starts_with("allow_yama_ptrace_scope: kernel.yama.ptrace_scope is 0"),
        "{said}"
    );
    // Every other override, not this one: still refused.
    let others = HostOverrides {
        allow_runner_swap: true,
        allow_module_autoload: true,
        allow_supplementary_groups: true,
        allow_binfmt_interpreters: true,
        allow_ext4_fast_commit: true,
        allow_yama_ptrace_scope: false,
    };
    let refused = check(&f.sources(), others).expect_err("refused");
    let ids: Vec<&str> = refused.iter().map(HostGap::id).collect();
    assert_eq!(ids, ["yama-ptrace-scope"]);
    // Not needed: not reported.
    f.write(YAMA, "1\n");
    assert_eq!(check(&f.sources(), over), Ok(vec![]));
}

#[test]
fn preflight_nsdelegate_and_features_have_no_override() {
    let f = Fixture::new("nsdelegate");
    f.cover_all();
    let every = HostOverrides {
        allow_runner_swap: true,
        allow_module_autoload: true,
        allow_supplementary_groups: true,
        allow_binfmt_interpreters: true,
        allow_ext4_fast_commit: true,
        allow_yama_ptrace_scope: true,
    };
    assert_eq!(check(&f.sources(), HostOverrides::default()), Ok(vec![]));
    // A remount without nsdelegate, while the runner lives.
    f.write(
        "proc/self/mountinfo",
        "30 1 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw,memory_recursiveprot\n",
    );
    let refused = check(&f.sources(), every).expect_err("refused");
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].id(), "nsdelegate");
    let text = render(&refused);
    assert!(
        text.contains("remount,nsdelegate") && text.contains("no override"),
        "{text}"
    );
    fs::remove_file(f.path("proc/self/mountinfo")).expect("rm");
    assert_eq!(
        check(&f.sources(), every).expect_err("refused")[0].id(),
        "nsdelegate"
    );
    f.write("proc/self/mountinfo", WITH_NSDELEGATE);
    // boneli-sys's own check.
    let sources = Sources {
        features: lacking,
        ..f.sources()
    };
    let refused = check(&sources, every).expect_err("refused");
    assert_eq!(
        refused,
        vec![HostGap::Features(vec![Missing::Cgroup2Missing])]
    );
    assert_eq!(refused[0].override_name(), None);
}

#[test]
fn preflight_overrides_are_reported() {
    let f = Fixture::new("overrides");
    f.status(1000, 1000, "10 1000");
    let interpreter = f.path("qemu");
    fs::write(&interpreter, "").expect("write");
    fs::set_permissions(&interpreter, fs::Permissions::from_mode(0o777)).expect("chmod");
    f.write(
        "proc/sys/fs/binfmt_misc/qemu-x",
        format!("enabled\ninterpreter {}\nflags: F\n", interpreter.display()),
    );
    f.write(YAMA, "0\n");
    let refused = check(&f.sources(), HostOverrides::default()).expect_err("refused");
    let ids: Vec<&str> = refused.iter().map(HostGap::id).collect();
    assert_eq!(
        ids,
        [
            "module-autoload",
            "supplementary-groups",
            "binfmt-interpreter",
            "yama-ptrace-scope"
        ]
    );
    // Each override lets its own check through, and only that one.
    let one = |host: HostOverrides| {
        check(&f.sources(), host)
            .expect_err("still refused")
            .iter()
            .map(HostGap::id)
            .collect::<Vec<_>>()
    };
    let modules = HostOverrides {
        allow_module_autoload: true,
        ..HostOverrides::default()
    };
    assert_eq!(
        one(modules),
        [
            "supplementary-groups",
            "binfmt-interpreter",
            "yama-ptrace-scope"
        ]
    );
    let groups = HostOverrides {
        allow_supplementary_groups: true,
        ..HostOverrides::default()
    };
    assert_eq!(
        one(groups),
        ["module-autoload", "binfmt-interpreter", "yama-ptrace-scope"]
    );
    let binfmt = HostOverrides {
        allow_binfmt_interpreters: true,
        ..HostOverrides::default()
    };
    assert_eq!(
        one(binfmt),
        [
            "module-autoload",
            "supplementary-groups",
            "yama-ptrace-scope"
        ]
    );
    let yama = HostOverrides {
        allow_yama_ptrace_scope: true,
        ..HostOverrides::default()
    };
    assert_eq!(
        one(yama),
        [
            "module-autoload",
            "supplementary-groups",
            "binfmt-interpreter"
        ]
    );
    let swap = HostOverrides {
        allow_runner_swap: true,
        ..HostOverrides::default()
    };
    assert_eq!(one(swap).len(), 4);
    // All four: run, and say what was let through.
    let every = HostOverrides {
        allow_module_autoload: true,
        allow_supplementary_groups: true,
        allow_binfmt_interpreters: true,
        allow_yama_ptrace_scope: true,
        ..HostOverrides::default()
    };
    let overridden = check(&f.sources(), every).expect("overridden");
    assert_eq!(overridden.len(), 4);
    for (o, name) in overridden.iter().zip([
        "allow_module_autoload",
        "allow_supplementary_groups",
        "allow_binfmt_interpreters",
        "allow_yama_ptrace_scope",
    ]) {
        assert!(o.to_string().starts_with(name), "{o}");
    }
    // An override that is not needed is not reported.
    f.cover_all();
    f.status(1000, 1000, "");
    fs::remove_file(f.path("proc/sys/fs/binfmt_misc/qemu-x")).expect("rm");
    f.write(YAMA, "1\n");
    assert_eq!(check(&f.sources(), every), Ok(vec![]));
}

#[test]
fn kmod_lines_and_tokens() {
    assert_eq!(
        logical_lines(b"a \\\nb\nc\\d\n\nlast"),
        vec![b"a b".to_vec(), b"cd".to_vec(), vec![], b"last".to_vec()]
    );
    let mut rest: &[u8] = b"  install\t\tcls_u32  /bin/false ";
    assert_eq!(token(&mut rest), Some(&b"install"[..]));
    assert_eq!(token(&mut rest), Some(&b"cls_u32"[..]));
    assert_eq!(rest, b" /bin/false ");
    let mut empty: &[u8] = b"  \t";
    assert_eq!(token(&mut empty), None);
    assert_eq!(kmod_underscores(b"cls-u32"), Some(b"cls_u32".to_vec()));
    assert_eq!(kmod_underscores(b"a[-x]-b"), Some(b"a[-x]_b".to_vec()));
    assert_eq!(kmod_underscores(b"a[x"), None);
    assert_eq!(kmod_underscores(b"a]"), None);
}

#[test]
fn fnmatch_forms() {
    let yes =
        |p: &str, n: &str| assert_eq!(fnmatch(p.as_bytes(), n.as_bytes()), Some(true), "{p} {n}");
    let no =
        |p: &str, n: &str| assert_eq!(fnmatch(p.as_bytes(), n.as_bytes()), Some(false), "{p} {n}");
    yes("cls_u32", "cls_u32");
    no("cls_u32", "cls_u3");
    no("cls_u3", "cls_u32");
    yes("cls_*", "cls_u32");
    yes("*", "");
    yes("*u*2", "cls_u32");
    no("*u*3", "cls_u32");
    yes("cls_u?2", "cls_u32");
    no("cls_u?", "cls_u32");
    yes("cls_[a-z]32", "cls_u32");
    no("cls_[!u]32", "cls_u32");
    no("cls_[^u]32", "cls_u32");
    yes("cls_[!x]32", "cls_u32");
    yes("[]x]", "]");
    yes("a\\*", "a*");
    no("a\\*", "ab");
    assert_eq!(fnmatch(b"cls_[[:alpha:]]", b"cls_u"), None);
    assert_eq!(fnmatch(b"cls_[u", b"cls_u"), None);
    assert_eq!(fnmatch(b"a\\", b"a"), None);
}

/// The module tree, kmod's configuration and the binfmt interpreters are
/// the host's only in the host's mount namespace, where the kernel's
/// modprobe helper and binfmt_misc resolve them. A runner in another user
/// or PID namespace, from Linux 6.17 on in another mount namespace, and on
/// every kernel with another mount at `/` than init's or none (a chroot),
/// is refused by both checks, under their overrides; so is one whose
/// init's mountinfo cannot be read before 6.17.
#[test]
fn preflight_host_mount_namespace() {
    let f = Fixture::new("mountns");
    f.cover_all();
    let proc = f.path("proc");
    let interpreter = f.path("qemu");
    fs::write(&interpreter, "").expect("write");
    fs::set_permissions(&interpreter, fs::Permissions::from_mode(0o755)).expect("chmod");
    f.status(
        fs::metadata(&interpreter)
            .expect("stat")
            .uid()
            .wrapping_add(1),
        1000,
        "",
    );
    f.write(
        "proc/sys/fs/binfmt_misc/qemu-x",
        format!("enabled\ninterpreter {}\nflags: F\n", interpreter.display()),
    );
    let both = |f: &Fixture| (f.modules(), binfmt(&proc));
    let passed = |f: &Fixture, case: &str| assert_eq!(both(f), (Ok(()), Ok(())), "{case}");
    let refused = |f: &Fixture, what: &str| {
        let (modules, binfmt) = both(f);
        for gap in [modules.expect_err(what), binfmt.expect_err(what)] {
            let text = gap.to_string();
            assert!(
                text.contains(what) && text.contains("host's mount namespace"),
                "{text}"
            );
        }
    };
    // Every release of these cases has the fixture's module tree.
    for release in ["6.16.9", "6.17.0", "7.2.10-200.fc44.x86_64", "x"] {
        symlink(RELEASE, f.path(&format!("modules/{release}"))).expect("symlink");
    }
    let release = |r: &str| f.write("proc/sys/kernel/osrelease", format!("{r}\n"));
    passed(&f, "all initial on the floor");
    release("7.2.10-200.fc44.x86_64");
    passed(&f, "all initial on 7.2");
    // A user namespace of its own, also where its map is the identity.
    f.ns("user", &format!("user:[{OTHER}]"));
    refused(&f, "user namespace of its own");
    f.ns("user", "user:[x]");
    refused(&f, "reads \"user:[x]\"");
    fs::remove_file(f.path("proc/self/ns/user")).expect("rm");
    refused(&f, "ns/user cannot be read");
    f.ns("user", &format!("user:[{USER_INIT}]"));
    // A PID namespace of its own: a container, whose pid 1 is its own.
    f.ns("pid", &format!("pid:[{OTHER}]"));
    refused(&f, "pid namespace of its own");
    f.ns("pid", &format!("pid:[{PID_INIT}]"));
    // The mount at `/`: another mount ID or root field than init's, or
    // none (a chroot), refuses on every kernel; init's own view decides.
    let root = |id: &str, root: &str| {
        format!(
            "{id} 1 0:37 {root} / rw,relatime shared:1 - btrfs /dev/vda3 rw\n\
             30 {id} 0:26 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 rw,nsdelegate\n"
        )
    };
    for (rel, mnt) in [
        ("7.2.10-200.fc44.x86_64", MNT_INIT),
        ("6.16.9", OTHER),
        (RELEASE, OTHER),
    ] {
        release(rel);
        f.ns("mnt", &format!("mnt:[{mnt}]"));
        // Before 6.17 the initial mount namespace has a boot-time inode, so
        // the same mount at `/` as init's is the host's view.
        passed(&f, rel);
        f.write("proc/self/mountinfo", root("77", "/root"));
        refused(
            &f,
            "/ is mount 77 (root /root), the host init's is mount 46",
        );
        f.write("proc/self/mountinfo", root("46", "/srv/jail"));
        refused(&f, "/ is mount 46 (root /srv/jail)");
        f.write(
            "proc/self/mountinfo",
            "30 1 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw,nsdelegate\n",
        );
        refused(&f, "has no mount at /, so its root is no mount point");
        f.write("proc/self/mountinfo", WITH_NSDELEGATE);
        f.write(
            "proc/1/mountinfo",
            "30 1 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n",
        );
        refused(&f, "1/mountinfo has no mount at /");
        f.write("proc/1/mountinfo", WITH_NSDELEGATE);
        passed(&f, rel);
        // A root field that is not UTF-8 is compared byte for byte, and a
        // refusal shows it escaped (ADR-063).
        let raw_root = |byte: u8| {
            let mut text = b"46 1 0:37 /r".to_vec();
            text.push(byte);
            text.extend_from_slice(
                b" / rw,relatime shared:1 - btrfs /dev/vda3 rw\n\
                  30 46 0:26 / /sys/fs/cgroup rw,nosuid shared:4 - cgroup2 cgroup2 rw,nsdelegate\n",
            );
            text
        };
        f.write("proc/self/mountinfo", raw_root(0xff));
        f.write("proc/1/mountinfo", raw_root(0xff));
        passed(&f, "a root field with 0xff in both");
        f.write("proc/self/mountinfo", raw_root(0xfe));
        refused(
            &f,
            "/ is mount 46 (root /r\\xfe), the host init's is mount 46 (root /r\\xff)",
        );
        f.write("proc/self/mountinfo", WITH_NSDELEGATE);
        f.write("proc/1/mountinfo", WITH_NSDELEGATE);
    }
    // init's mountinfo unreadable (hidepid): from 6.17 the initial mount
    // inode decides, before it nothing can.
    fs::remove_file(f.path("proc/1/mountinfo")).expect("rm");
    refused(&f, "1/mountinfo cannot be read");
    release("6.16.9");
    refused(&f, "1/mountinfo cannot be read");
    release("7.2.10-200.fc44.x86_64");
    f.ns("mnt", &format!("mnt:[{MNT_INIT}]"));
    passed(&f, "init's mountinfo unreadable on 7.2");
    f.write("proc/1/mountinfo", WITH_NSDELEGATE);
    // Another mount namespace inode from 6.17 on, even beside the same
    // mount at `/`, and a release that cannot be read.
    f.ns("mnt", &format!("mnt:[{OTHER}]"));
    refused(&f, "is not the initial one");
    release("6.17.0");
    refused(&f, "is not the initial one");
    release("x");
    refused(&f, "cannot be told");
    fs::remove_file(f.path("proc/self/ns/mnt")).expect("rm");
    refused(&f, "ns/mnt cannot be read");
    // Outside, but nothing the kernel could load or run: modules disabled,
    // binfmt_misc disabled.
    f.ns("user", &format!("user:[{OTHER}]"));
    f.write("proc/sys/kernel/modules_disabled", "1\n");
    f.write("proc/sys/fs/binfmt_misc/status", "disabled\n");
    passed(&f, "nothing to load or run");
}

/// A host whose only oddity is a FUSE mount at a point that is not UTF-8
/// needs no override (ADR-063): in the runner's and in init's mountinfo,
/// with the initial mount inode (where an unreadable init's file would
/// pass) and before 6.17 with another one (where init's file decides).
#[test]
fn preflight_non_utf8_mount_point_needs_no_override() {
    let fuse: &[u8] = b"90 46 0:95 / /home/u/m\xffnt rw,nosuid,nodev,relatime shared:60 - \
                        fuse.sshfs h:/\xff rw,user_id=1000,group_id=1000";
    for (release, mnt) in [(RELEASE, MNT_INIT), ("6.16.9", OTHER)] {
        let f = Fixture::new("non-utf8-host");
        f.cover_all();
        if release != RELEASE {
            symlink(RELEASE, f.path(&format!("modules/{release}"))).expect("symlink");
        }
        f.write("proc/sys/kernel/osrelease", format!("{release}\n"));
        f.ns("mnt", &format!("mnt:[{mnt}]"));
        assert_eq!(
            check(&f.sources(), HostOverrides::default()),
            Ok(vec![]),
            "{release}: without the line"
        );
        for file in ["proc/self/mountinfo", "proc/1/mountinfo"] {
            let mut text = fs::read(f.path(file)).expect("read");
            text.extend_from_slice(fuse);
            text.push(b'\n');
            f.write(file, &text);
        }
        assert_eq!(
            check(&f.sources(), HostOverrides::default()),
            Ok(vec![]),
            "{release}"
        );
    }
}

#[test]
fn kernel_release_forms() {
    assert_eq!(release_of("7.2.10-200.fc44.x86_64"), Some((7, 2)));
    assert_eq!(release_of("6.1.0-56-amd64"), Some((6, 1)));
    assert_eq!(release_of("6.17-rc1"), Some((6, 17)));
    assert_eq!(release_of("6.17.0"), Some((6, 17)));
    for odd in ["", "x", "6", "6.x", "-6.1"] {
        assert_eq!(release_of(odd), None, "{odd:?}");
    }
}

#[test]
fn root_mount_forms() {
    let found = |id: &'static [u8], root: &'static [u8]| Some((id, root));
    assert_eq!(
        root_mount(b"46 1 0:37 /root / rw - btrfs x rw\n30 46 0:26 / /sys rw - sysfs x rw\n"),
        found(b"46", b"/root")
    );
    // The last mount on `/` hides the earlier ones.
    assert_eq!(
        root_mount(b"46 1 0:37 /root / rw - btrfs x rw\n90 46 0:50 / / rw - tmpfs x rw\n"),
        found(b"90", b"/")
    );
    // Bytes that are not UTF-8 (ADR-063): in another line they change
    // nothing, in the root field they are the field, and an earlier `/`
    // line that holds them is still hidden by a later one.
    assert_eq!(
        root_mount(
            b"40 1 0:90 / /m\xffnt rw - fuse.s\xff h rw\n46 1 0:37 /root / rw - btrfs x rw\n"
        ),
        found(b"46", b"/root")
    );
    assert_eq!(
        root_mount(b"46 1 0:37 /r\xff / rw - btrfs x\xff rw\n"),
        found(b"46", b"/r\xff")
    );
    assert_eq!(
        root_mount(b"46 1 0:37 /r\xff / rw - btrfs x rw\n90 46 0:50 / / rw - tmpfs x rw"),
        found(b"90", b"/")
    );
    for none in [
        b"".as_slice(),
        b"30 1 0:26 / /sys rw - sysfs x rw\n",
        b"46 1 0:37 /root",
        b"46 1 0:37 / /x\\040y rw",
        b"46 1 0:37 / /\xff rw",
    ] {
        assert_eq!(root_mount(none), None, "{none:?}");
    }
}

/// What the probe seam of the fixtures does, per test thread:
/// `root_file_system` calls the probe on the caller's thread.
#[derive(Default)]
struct Probe {
    /// How often the probe ran.
    calls: u32,
    /// The call that makes the counters move: `fc_info` gets one commit.
    moves_on: Option<u32>,
    /// The `fc_info` file the move writes.
    fc_info: Option<PathBuf>,
    /// The probe fails.
    fails: bool,
    /// The root of every call, in order.
    roots: Vec<PathBuf>,
}

thread_local! {
    static PROBE: RefCell<Probe> = RefCell::new(Probe::default());
}

/// The fixtures' probe: counts the call, and fails or moves the counters
/// when the test says so.
fn fixture_probe(root: &Path) -> io::Result<()> {
    PROBE.with(|p| {
        let mut p = p.borrow_mut();
        p.calls += 1;
        p.roots.push(root.to_path_buf());
        if p.fails {
            return Err(io::Error::other("the fixture's probe fails"));
        }
        if p.moves_on == Some(p.calls) {
            let file = p.fc_info.clone().expect("an fc_info to move");
            fs::write(file, fc_info(1, 0)).expect("write fc_info");
        }
        Ok(())
    })
}

/// Resets the probe seam of this thread.
fn reset_probe(moves_on: Option<u32>, fc_info: Option<PathBuf>, fails: bool) {
    PROBE.with(|p| {
        *p.borrow_mut() = Probe {
            calls: 0,
            moves_on,
            fc_info,
            fails,
            roots: Vec::new(),
        };
    });
}

fn probe_calls() -> u32 {
    PROBE.with(|p| p.borrow().calls)
}

/// An `fc_info` text as Linux 6.1 and 7.2 print it.
fn fc_info(commits: u64, ineligible: u64) -> String {
    format!(
        "fc stats:\n{commits} commits\n{ineligible} ineligible\n0 numblks\n0us avg_commit_time\n\
         Ineligible reasons:\n\"Extended attributes changed\":\t0\n\"Cross rename\":\t0\n"
    )
}

/// The device of the fixture's adapter root as mountinfo names it.
const DEVICE: &str = "vdz";

impl Fixture {
    /// The adapter root, a real directory: its `st_dev` is what the check
    /// looks up.
    fn root(&self) -> PathBuf {
        let root = self.path("root");
        fs::create_dir_all(&root).expect("mkdir root");
        root
    }

    /// The `<major>:<minor>` of the root's device.
    fn root_dev(&self) -> String {
        let (major, minor) = dev_numbers(fs::metadata(self.root()).expect("stat").dev());
        format!("{major}:{minor}")
    }

    /// The root on a file system of type `kind`, device [`DEVICE`], with
    /// its sysfs link and an `fc_info` of `counters` (none: no file).
    fn on(&self, kind: &str, counters: Option<(u64, u64)>) {
        let dev = self.root_dev();
        self.write(
            "proc/self/mountinfo",
            format!(
                "30 1 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw,nsdelegate\n\
                 61 1 {dev} / /srv rw,relatime shared:7 - {kind} /dev/{DEVICE} rw\n"
            ),
        );
        let link = self.path(&format!("sys/dev/block/{dev}"));
        fs::create_dir_all(link.parent().expect("a parent")).expect("mkdir -p");
        let _ = fs::remove_file(&link);
        symlink(format!("../../devices/virtual/block/{DEVICE}"), &link).expect("symlink");
        if let Some((commits, ineligible)) = counters {
            self.write(
                &format!("proc/fs/ext4/{DEVICE}/fc_info"),
                fc_info(commits, ineligible),
            );
        }
    }

    fn fc_info_path(&self) -> PathBuf {
        self.path(&format!("proc/fs/ext4/{DEVICE}/fc_info"))
    }

    fn root_check(&self, host: HostOverrides, probes: u32) -> Result<Option<Overridden>, HostGap> {
        root_file_system(&self.sources(), &self.root(), host, probes)
    }
}

fn ext4_gap_text(result: Result<Option<Overridden>, HostGap>) -> String {
    match result {
        Err(gap @ HostGap::Ext4FastCommit { .. }) => {
            assert_eq!(gap.id(), "ext4-fast-commit");
            gap.to_string()
        }
        other => panic!("not refused for fast commits: {other:?}"),
    }
}

/// Counters already above 0, a used file system with fast commits, refuse
/// without a probe; so does `ineligible` alone, the first `fsync` since the
/// mount, and `commits` alone.
#[test]
fn fast_commit_counters_refuse() {
    for (commits, ineligible) in [(3, 0), (0, 1), (5, 2)] {
        let f = Fixture::new("fc-refuse");
        f.on("ext4", Some((commits, ineligible)));
        reset_probe(None, None, false);
        let text = ext4_gap_text(f.root_check(HostOverrides::default(), FAST_COMMIT_PROBES));
        assert_eq!(probe_calls(), 0, "no probe once the counters moved");
        assert!(
            text.contains(DEVICE)
                && text.contains(&format!("{commits} commits"))
                && text.contains(&format!("{ineligible} ineligible")),
            "{text}"
        );
        assert!(
            text.contains("11.6 s")
                && text.contains("ADR-049")
                && text.contains("allow_ext4_fast_commit"),
            "{text}"
        );
    }
}

/// The probe runs until the counters move, the last of the three included.
#[test]
fn fast_commit_probe_until_counters_move() {
    for moves_on in 1..=FAST_COMMIT_PROBES {
        let f = Fixture::new("fc-probe");
        f.on("ext4", Some((0, 0)));
        reset_probe(Some(moves_on), Some(f.fc_info_path()), false);
        ext4_gap_text(f.root_check(HostOverrides::default(), FAST_COMMIT_PROBES));
        assert_eq!(probe_calls(), moves_on);
    }
    assert_eq!(FAST_COMMIT_PROBES, 3);
}

/// Counters that stay 0 pass after exactly the probes asked for, and
/// without any when none is asked for (every `create`).
#[test]
fn fast_commit_absent_after_three_probes() {
    let f = Fixture::new("fc-absent");
    f.on("ext4", Some((0, 0)));
    reset_probe(None, None, false);
    assert_eq!(
        f.root_check(HostOverrides::default(), FAST_COMMIT_PROBES),
        Ok(None)
    );
    assert_eq!(probe_calls(), 3);
    reset_probe(None, None, false);
    assert_eq!(f.root_check(HostOverrides::default(), 0), Ok(None));
    assert_eq!(probe_calls(), 0);
}

/// Devices of the lines that are no fixture's root: far from any device
/// number a scratch directory gets.
const ELSEWHERE: [&str; 4] = ["4093:1", "4093:2", "4093:3", "4093:4"];

/// Lines of other devices that are not UTF-8 change nothing (ADR-063 D2):
/// raw bytes above 0x7f in a mount point, a root, a source and a FUSE
/// subtype, a line cut short, a malformed escape, first in the file and
/// last without a newline. The root's own line is judged: it passes after
/// the probes, and refuses on counters that moved.
#[test]
fn fast_commit_ignores_non_utf8_lines_elsewhere() {
    for (counters, refused) in [((0, 0), false), ((1, 0), true)] {
        let f = Fixture::new("fc-elsewhere");
        f.on("ext4", Some(counters));
        assert!(!ELSEWHERE.contains(&f.root_dev().as_str()));
        let [a, b, c, d] = ELSEWHERE;
        let mut text = format!("40 1 {a} / /home/u/m").into_bytes();
        text.extend_from_slice(
            b"\xffnt rw,nosuid shared:3 - fuse.sshfs\xff h:/\xff rw,user_id=1000,group_id=1000\n",
        );
        text.extend(fs::read(f.path("proc/self/mountinfo")).expect("read"));
        for (dev, rest) in [
            (b, b"/\xfe /mnt/\x80x rw - tmpfs t\xff rw\n".as_slice()),
            (c, b"/ /cut/\xff rw\n"),
            (c, b"/ /bad/\xff\\400 rw - tmpfs t rw\n"),
            (d, b"/ /z\xff rw - fuse.a\xffb s\xff rw"),
        ] {
            text.extend_from_slice(format!("41 1 {dev} ").as_bytes());
            text.extend_from_slice(rest);
        }
        f.write("proc/self/mountinfo", &text);
        reset_probe(None, None, false);
        let found = f.root_check(HostOverrides::default(), FAST_COMMIT_PROBES);
        if refused {
            let text = ext4_gap_text(found);
            assert!(text.contains("is on ext4 with fast commits"), "{text}");
            assert_eq!(probe_calls(), 0);
        } else {
            assert_eq!(found, Ok(None));
            assert_eq!(probe_calls(), FAST_COMMIT_PROBES);
        }
    }
}

/// A root whose device's only line has a mount point that is not UTF-8 is
/// judged, never skipped as "no line" (which would pass): it refuses on
/// counters that moved and passes after the probes.
#[test]
fn fast_commit_judges_a_root_at_a_non_utf8_mount_point() {
    for (counters, refused) in [((1, 0), true), ((0, 0), false)] {
        let f = Fixture::new("fc-non-utf8");
        f.on("ext4", Some(counters));
        let mut text = format!(
            "30 1 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw,nsdelegate\n61 1 {} / /srv",
            f.root_dev()
        )
        .into_bytes();
        text.extend_from_slice(b"\xff rw,relatime shared:7 - ext4 /dev/");
        text.extend_from_slice(format!("{DEVICE} rw\n").as_bytes());
        f.write("proc/self/mountinfo", &text);
        reset_probe(None, None, false);
        let found = f.root_check(HostOverrides::default(), FAST_COMMIT_PROBES);
        if refused {
            let text = ext4_gap_text(found);
            assert!(text.contains("is on ext4 with fast commits"), "{text}");
        } else {
            assert_eq!(found, Ok(None));
            assert_eq!(probe_calls(), FAST_COMMIT_PROBES);
        }
    }
}

/// Whatever cannot be read or parsed refuses ("cannot be told"), and the
/// override lets each through, reported.
#[test]
fn fast_commit_cannot_tell_refuses() {
    type Setup = fn(&Fixture);
    let cases: Vec<(&str, Setup)> = vec![
        ("no sysfs link", |f| {
            fs::remove_file(f.path(&format!("sys/dev/block/{}", f.root_dev()))).expect("rm");
        }),
        ("no fs/ext4 directory", |f| {
            fs::remove_dir_all(f.path("proc/fs/ext4")).expect("rm");
        }),
        ("an empty fc_info", |f| {
            fs::write(f.fc_info_path(), "").expect("write");
        }),
        ("no ineligible line", |f| {
            fs::write(f.fc_info_path(), "fc stats:\n0 commits\n0 numblks\n").expect("write");
        }),
        ("no commits line", |f| {
            fs::write(f.fc_info_path(), "fc stats:\n0 ineligible\n").expect("write");
        }),
        ("the commits line twice", |f| {
            fs::write(f.fc_info_path(), "0 commits\n0 ineligible\n0 commits\n").expect("write");
        }),
        ("a negative count", |f| {
            fs::write(f.fc_info_path(), "-1 commits\n0 ineligible\n").expect("write");
        }),
        ("a count with a sign", |f| {
            fs::write(f.fc_info_path(), "+1 commits\n0 ineligible\n").expect("write");
        }),
        ("a count in exponent form", |f| {
            fs::write(f.fc_info_path(), "1e3 commits\n0 ineligible\n").expect("write");
        }),
        ("a count above u64::MAX", |f| {
            fs::write(
                f.fc_info_path(),
                "0 commits\n18446744073709551616 ineligible\n",
            )
            .expect("write");
        }),
        ("lines that disagree", |f| {
            let dev = f.root_dev();
            f.write(
                "proc/self/mountinfo",
                format!(
                    "61 1 {dev} / /srv rw - ext4 /dev/{DEVICE} rw\n\
                     62 1 {dev} / /mnt rw - xfs /dev/{DEVICE} rw\n"
                ),
            );
        }),
        ("a device line without a type", |f| {
            let dev = f.root_dev();
            f.write("proc/self/mountinfo", format!("61 1 {dev} / /srv rw\n"));
        }),
        ("no mountinfo", |f| {
            fs::remove_file(f.path("proc/self/mountinfo")).expect("rm");
        }),
        // The root device's lines are parsed strictly also where they are
        // not UTF-8 (ADR-063 D2).
        (
            "the root's line cut short at a non-UTF-8 mount point",
            |f| {
                let mut text = format!("61 1 {} / /srv", f.root_dev()).into_bytes();
                text.extend_from_slice(b"\xff rw\n");
                f.write("proc/self/mountinfo", &text);
            },
        ),
        ("the root's line with \\400 beside 0xff", |f| {
            let mut text = format!("61 1 {} / /srv", f.root_dev()).into_bytes();
            text.extend_from_slice(b"\xff\\400 rw - ext4 /dev/vdz rw\n");
            f.write("proc/self/mountinfo", &text);
        }),
        ("lines that disagree, one not UTF-8", |f| {
            let dev = f.root_dev();
            let mut text = format!("61 1 {dev} / /srv rw - ext4 /dev/{DEVICE} rw\n62 1 {dev} / /m")
                .into_bytes();
            text.extend_from_slice(b"\xff rw - xfs /dev/vdz rw\n");
            f.write("proc/self/mountinfo", &text);
        }),
    ];
    for (what, setup) in cases {
        let f = Fixture::new("fc-unknown");
        f.on("ext4", Some((0, 0)));
        setup(&f);
        reset_probe(None, None, false);
        let text = ext4_gap_text(f.root_check(HostOverrides::default(), FAST_COMMIT_PROBES));
        assert!(text.contains("cannot be told"), "{what}: {text}");
        let over = HostOverrides {
            allow_ext4_fast_commit: true,
            ..HostOverrides::default()
        };
        reset_probe(None, None, false);
        match f.root_check(over, FAST_COMMIT_PROBES) {
            Ok(Some(Overridden::Host(gap))) => assert_eq!(gap.id(), "ext4-fast-commit", "{what}"),
            other => panic!("{what}: not overridden: {other:?}"),
        }
    }
    // A probe that fails.
    let f = Fixture::new("fc-unknown");
    f.on("ext4", Some((0, 0)));
    reset_probe(None, None, true);
    let text = ext4_gap_text(f.root_check(HostOverrides::default(), FAST_COMMIT_PROBES));
    assert!(
        text.contains("cannot be told") && text.contains("probe"),
        "{text}"
    );
    assert_eq!(probe_calls(), 1);
}

/// A root on another file system, or on a device without a mountinfo line
/// (a btrfs subvolume's own device number), passes: no probe and no read
/// of `fc_info`, which the fixture does not have.
#[test]
fn fast_commit_other_file_systems_pass() {
    for kind in [
        "btrfs",
        "xfs",
        "tmpfs",
        "f2fs",
        "ext4dev",
        "fuse.ext4",
        "fuse.fuse-overlayfs",
    ] {
        let f = Fixture::new("fc-other");
        f.on(kind, None);
        fs::remove_dir_all(f.path("sys")).expect("rm sys");
        reset_probe(None, None, false);
        assert_eq!(
            f.root_check(HostOverrides::default(), FAST_COMMIT_PROBES),
            Ok(None),
            "{kind}"
        );
        assert_eq!(probe_calls(), 0, "{kind}");
    }
    let f = Fixture::new("fc-other");
    f.on("ext4", None);
    f.write(
        "proc/self/mountinfo",
        "46 1 0:37 /root / rw - btrfs /dev/vda3 rw\n",
    );
    if f.root_dev() != "0:37" {
        reset_probe(None, None, false);
        assert_eq!(
            f.root_check(HostOverrides::default(), FAST_COMMIT_PROBES),
            Ok(None)
        );
        assert_eq!(probe_calls(), 0);
    }
}

/// ext2 and ext3 mounts run on the ext4 driver too, so all three go to
/// `fc_info`.
#[test]
fn fast_commit_ext_types_checked() {
    for kind in ["ext2", "ext3", "ext4"] {
        let f = Fixture::new("fc-ext");
        f.on(kind, Some((1, 0)));
        reset_probe(None, None, false);
        let text = ext4_gap_text(f.root_check(HostOverrides::default(), FAST_COMMIT_PROBES));
        assert!(text.contains(kind), "{kind}: {text}");
        let f = Fixture::new("fc-ext");
        f.on(kind, None);
        let text = ext4_gap_text(f.root_check(HostOverrides::default(), FAST_COMMIT_PROBES));
        assert!(text.contains("cannot be told"), "{kind}: {text}");
    }
}

#[test]
fn mountinfo_type_of_device() {
    // Optional fields before the separator.
    assert_eq!(
        mount_type(
            b"61 1 8:1 / /srv rw,relatime shared:1 master:2 - ext4 /dev/sda1 rw\n",
            8,
            1
        ),
        Ok(Some(b"ext4".to_vec()))
    );
    // A mount point with an escaped blank, and a line without optional
    // fields.
    assert_eq!(
        mount_type(b"61 1 8:1 / /srv\\040x rw - ext4 /dev/sda1 rw\n", 8, 1),
        Ok(Some(b"ext4".to_vec()))
    );
    // Bind mounts of the same device agree: one verdict.
    assert_eq!(
        mount_type(
            b"61 1 253:300 / /srv rw - ext4 /dev/dm-3 rw\n\
             70 61 253:300 /pods /var/lib/x rw shared:4 - ext4 /dev/dm-3 rw\n",
            253,
            300
        ),
        Ok(Some(b"ext4".to_vec()))
    );
    // Same minor, another major, and the other way round: not the device.
    let text = b"61 1 9:1 / /a rw - xfs /dev/md1 rw\n\
                62 1 8:10 / /b rw - btrfs /dev/sda10 rw\n\
                63 1 8:1 / /c rw - ext4 /dev/sda1 rw\n";
    assert_eq!(mount_type(text, 8, 1), Ok(Some(b"ext4".to_vec())));
    assert_eq!(mount_type(text, 9, 1), Ok(Some(b"xfs".to_vec())));
    assert_eq!(mount_type(text, 1, 8), Ok(None));
    // No line: not a file system on a block device.
    assert_eq!(mount_type(b"", 8, 1), Ok(None));
    // Lines that disagree, and a line without a type.
    assert!(
        mount_type(
            b"61 1 8:1 / /a rw - ext4 x rw\n62 1 8:1 / /b rw - xfs x rw\n",
            8,
            1
        )
        .is_err()
    );
    assert!(mount_type(b"61 1 8:1 / /a rw -\n", 8, 1).is_err());
    assert!(mount_type(b"61 1 8:1 / /a rw\n", 8, 1).is_err());
    // The type is decoded like the other fields: a FUSE subtype is the
    // mounter's string (ADR-063 D3). Raw bytes stay, a malformed escape is
    // an error.
    assert_eq!(
        mount_type(b"61 1 0:90 / /m rw - fuse.a\\040b s rw\n", 0, 90),
        Ok(Some(b"fuse.a b".to_vec()))
    );
    assert_eq!(
        mount_type(b"61 1 0:90 / /m rw - fuse.\xff s rw\n", 0, 90),
        Ok(Some(b"fuse.\xff".to_vec()))
    );
    assert!(mount_type(b"61 1 0:90 / /m rw - fuse.\\400 s rw\n", 0, 90).is_err());
}

#[test]
fn dev_numbers_split_like_glibc() {
    assert_eq!(dev_numbers(0x801), (8, 1));
    assert_eq!(dev_numbers(0x1_0302), (259, 2));
    assert_eq!(dev_numbers(0x10_fd2c), (253, 300));
    assert_eq!(dev_numbers(0x1000_0000_0000), (4096, 0));
    // A shift without the mask reads minor 0x1_0000_0100 here.
    assert_eq!(dev_numbers(0x1000_0010_0000), (4096, 256));
    assert_eq!(dev_numbers(0), (0, 0));
    assert_eq!(dev_numbers(u64::MAX), (u32::MAX, u32::MAX));
}

#[test]
fn fc_info_counters() {
    assert_eq!(fc_counters(&fc_info(7, 2)), Ok((7, 2)));
    assert_eq!(fc_counters(&fc_info(u64::MAX, 0)), Ok((u64::MAX, 0)));
    for bad in [
        "",
        "0 commits\n",
        "0 ineligible\n",
        "0 commits\n0 ineligible\n1 ineligible\n",
        "x commits\n0 ineligible\n",
        " commits\n0 ineligible\n",
    ] {
        assert!(fc_counters(bad).is_err(), "{bad:?}");
    }
}

/// The new override is reported like the other three: its id, its name and
/// the text in `Overridden`'s Display.
#[test]
fn fast_commit_override_is_reported() {
    let f = Fixture::new("fc-override");
    f.on("ext4", Some((2, 1)));
    let over = HostOverrides {
        allow_ext4_fast_commit: true,
        ..HostOverrides::default()
    };
    reset_probe(None, None, false);
    let Ok(Some(overridden)) = f.root_check(over, FAST_COMMIT_PROBES) else {
        panic!("not overridden");
    };
    let Overridden::Host(gap) = &overridden else {
        panic!("not a preflight gap: {overridden}");
    };
    assert_eq!(gap.id(), "ext4-fast-commit");
    assert_eq!(
        gap.override_name(),
        Some("HostOverrides::allow_ext4_fast_commit")
    );
    let said = overridden.to_string();
    assert!(
        said.starts_with("allow_ext4_fast_commit: ") && said.contains("2 commits"),
        "{said}"
    );
    // The other overrides do not let it through.
    let others = HostOverrides {
        allow_runner_swap: true,
        allow_module_autoload: true,
        allow_supplementary_groups: true,
        allow_binfmt_interpreters: true,
        allow_ext4_fast_commit: false,
        allow_yama_ptrace_scope: true,
    };
    ext4_gap_text(f.root_check(others, FAST_COMMIT_PROBES));
    // Not needed: not reported.
    f.on("xfs", None);
    assert_eq!(f.root_check(over, FAST_COMMIT_PROBES), Ok(None));
}

/// Backing types are judged by the names the kernel registers: OrangeFS
/// is `pvfs2` (`fs/orangefs/orangefs-mod.c`, `orangefs_fs_type`, `.name =
/// "pvfs2"`, line 48 on v6.1 and on master), listed `nodev`, and no kernel
/// registers `orangefs` (ADR-063 D4), so neither passes (ADR-067).
#[test]
fn network_types_are_the_kernels() {
    let f = Fixture::new("net-names");
    let sources = f.sources();
    let pvfs2 = backing_type_known(&sources, b"pvfs2").expect_err("pvfs2");
    assert!(pvfs2.contains("lists it as nodev"), "{pvfs2}");
    let orangefs = backing_type_known(&sources, b"orangefs").expect_err("orangefs");
    assert!(orangefs.contains("does not list it"), "{orangefs}");
}

// --- Stacked roots (#190, ADR-049 D7) ------------------------------------

/// The anonymous device of the fixtures' overlay or ecryptfs mount, and
/// the block device beneath it ([`DEVICE`] in the fixture's sysfs).
const STACK_DEV: (u32, u32) = (0, 77);
const BACK_DEV: (u32, u32) = (253, 9);

/// The fixtures' paths. They do not exist: the stat and mark seams answer
/// for them, and the probe seam writes nothing.
const OVL_POINT: &str = "/bf-fixture/srv";
const OVL_ROOT: &str = "/bf-fixture/srv/pods/root";
const UPPER: &str = "/bf-fixture/disk/upper";
const UPPER_ROOT: &str = "/bf-fixture/disk/upper/pods/root";
const ECR_POINT: &str = "/bf-fixture/home";
const ECR_ROOT: &str = "/bf-fixture/home/pods/root";
const LOWER: &str = "/bf-fixture/disk/.private";

/// An overlay's super options with [`UPPER`] as its upper directory.
const OVL_OPTS: &str =
    "rw,lowerdir=/bf-fixture/lower,upperdir=/bf-fixture/disk/upper,workdir=/bf-fixture/disk/work";

/// glibc's `makedev`, the inverse of [`dev_numbers`].
fn makedev((major, minor): (u32, u32)) -> u64 {
    let (major, minor) = (u64::from(major), u64::from(minor));
    (minor & 0xff) | ((major & 0xfff) << 8) | ((minor & !0xff) << 12) | ((major & !0xfff) << 32)
}

/// What the stat seam answers for a path: its device and inode, or an error.
type Stat = Result<(u64, u64), ErrorKind>;

thread_local! {
    /// What the stat seam answers per path; any other path is stat'ed.
    static STATS: RefCell<BTreeMap<PathBuf, Stat>> = const { RefCell::new(BTreeMap::new()) };
    static MARK: RefCell<Mark> = RefCell::new(Mark::default());
    /// What the file system id seam answers per path; any other path is
    /// an error, so a test that reads one it did not set fails.
    static FS_IDS: RefCell<BTreeMap<PathBuf, Result<u64, ErrorKind>>> =
        const { RefCell::new(BTreeMap::new()) };
}

fn fixture_fs_id(path: &Path) -> io::Result<u64> {
    match FS_IDS.with(|s| s.borrow().get(path).copied()) {
        Some(Ok(id)) => Ok(id),
        Some(Err(kind)) => Err(io::Error::from(kind)),
        None => Err(io::Error::other(format!(
            "no fixture file system id for {}",
            path.display()
        ))),
    }
}

fn set_fs_id(path: impl AsRef<Path>, id: Result<u64, ErrorKind>) {
    FS_IDS.with(|s| s.borrow_mut().insert(path.as_ref().to_path_buf(), id));
}

/// The file system id of the fixtures' lower file system.
const LOWER_ID: u64 = 0x5d1c_77a0_93e4_0b12;

fn fixture_stat(path: &Path) -> io::Result<(u64, u64)> {
    match STATS.with(|s| s.borrow().get(path).copied()) {
        Some(Ok(found)) => Ok(found),
        Some(Err(kind)) => Err(io::Error::from(kind)),
        None => fs::metadata(path).map(|m| (m.dev(), m.ino())),
    }
}

fn set_stat(path: impl AsRef<Path>, dev: (u32, u32), ino: u64) {
    STATS.with(|s| {
        s.borrow_mut()
            .insert(path.as_ref().to_path_buf(), Ok((makedev(dev), ino)))
    });
}

fn fail_stat(path: impl AsRef<Path>, kind: ErrorKind) {
    STATS.with(|s| {
        s.borrow_mut()
            .insert(path.as_ref().to_path_buf(), Err(kind))
    });
}

/// The inode number the fixtures' mark has in the root.
const MARK_INO: u64 = 11;

/// The mark seam: a file made in the root appears in one directory, the
/// true upper directory, and nowhere else; or making it fails.
#[derive(Default)]
struct Mark {
    seen_in: Option<PathBuf>,
    fails: Option<ErrorKind>,
    /// The inode number the directory shows for the file of the mark's
    /// name; none: the root's, [`MARK_INO`].
    backing_ino: Option<u64>,
    /// Every call: the root, and the directory looked in.
    calls: Vec<(PathBuf, PathBuf)>,
}

fn fixture_mark(root: &Path, backing: &Path) -> io::Result<MarkSeen> {
    MARK.with(|m| {
        let mut m = m.borrow_mut();
        m.calls.push((root.to_path_buf(), backing.to_path_buf()));
        match m.fails {
            Some(kind) => Err(io::Error::from(kind)),
            None if m.seen_in.as_deref() == Some(backing) => Ok(MarkSeen::Seen {
                root_ino: MARK_INO,
                backing_ino: m.backing_ino.unwrap_or(MARK_INO),
            }),
            None => Ok(MarkSeen::Absent),
        }
    })
}

fn reset_mark(seen_in: Option<&Path>, fails: Option<ErrorKind>) {
    MARK.with(|m| {
        *m.borrow_mut() = Mark {
            seen_in: seen_in.map(Path::to_path_buf),
            fails,
            backing_ino: None,
            calls: Vec::new(),
        };
    });
}

/// The file of the mark's name in the upper directory has the inode
/// number `ino`.
fn set_mark_backing_ino(ino: u64) {
    MARK.with(|m| m.borrow_mut().backing_ino = Some(ino));
}

thread_local! {
    /// What the canonical seam answers per path; any other path is
    /// itself.
    static CANONICAL: RefCell<BTreeMap<PathBuf, Result<PathBuf, ErrorKind>>> =
        const { RefCell::new(BTreeMap::new()) };
    /// What the ecryptfs proof seam answers, and every request it got.
    static PROOF: RefCell<(Result<LowerVerdict, ErrorKind>, Vec<LowerProof>)> =
        const { RefCell::new((Ok(LowerVerdict::Proved), Vec::new())) };
}

fn fixture_canonical(path: &Path) -> io::Result<PathBuf> {
    match CANONICAL.with(|c| c.borrow().get(path).cloned()) {
        Some(Ok(found)) => Ok(found),
        Some(Err(kind)) => Err(io::Error::from(kind)),
        None => Ok(path.to_path_buf()),
    }
}

fn set_canonical(path: impl AsRef<Path>, to: Result<&str, ErrorKind>) {
    CANONICAL.with(|c| {
        c.borrow_mut()
            .insert(path.as_ref().to_path_buf(), to.map(PathBuf::from))
    });
}

fn fixture_lower_proof(proof: &LowerProof) -> io::Result<LowerVerdict> {
    PROOF.with(|l| {
        let mut l = l.borrow_mut();
        l.1.push(proof.clone());
        l.0.clone().map_err(io::Error::from)
    })
}

/// The ecryptfs proof seam answers `verdict` from now on, with no request
/// seen.
fn reset_lower(verdict: Result<LowerVerdict, ErrorKind>) {
    PROOF.with(|l| *l.borrow_mut() = (verdict, Vec::new()));
}

fn lower_calls() -> Vec<LowerProof> {
    PROOF.with(|l| l.borrow().1.clone())
}

fn mark_calls() -> Vec<(PathBuf, PathBuf)> {
    MARK.with(|m| m.borrow().calls.clone())
}

fn probe_roots() -> Vec<PathBuf> {
    PROBE.with(|p| p.borrow().roots.clone())
}

/// A value as `seq_escape` prints it: the bytes of `set` as `\ooo`, every
/// other byte as itself.
fn kernel_escape(value: &[u8], set: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    for b in value {
        if set.contains(b) {
            out.extend_from_slice(format!("\\{b:03o}").as_bytes());
        } else {
            out.push(*b);
        }
    }
    out
}

impl Fixture {
    /// The mountinfo of a stacked root: the lines `stacked` (device
    /// [`STACK_DEV`]), and a line of `backing` type for [`BACK_DEV`] at
    /// `/bf-fixture/disk` (none: no line), with its sysfs link and an
    /// `fc_info` of `counters` (none: no file).
    fn stacked<B: AsRef<[u8]>>(
        &self,
        stacked: impl AsRef<[u8]>,
        backing: Option<B>,
        counters: Option<(u64, u64)>,
    ) {
        let (major, minor) = BACK_DEV;
        let mut text = b"30 1 0:26 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw,nsdelegate\n".to_vec();
        if let Some(kind) = backing {
            text.extend_from_slice(
                format!("61 1 {major}:{minor} / /bf-fixture/disk rw,relatime shared:7 - ")
                    .as_bytes(),
            );
            text.extend_from_slice(kind.as_ref());
            text.extend_from_slice(format!(" /dev/{DEVICE} rw\n").as_bytes());
        }
        text.extend_from_slice(stacked.as_ref());
        self.write("proc/self/mountinfo", &text);
        let link = self.path(&format!("sys/dev/block/{major}:{minor}"));
        fs::create_dir_all(link.parent().expect("a parent")).expect("mkdir -p");
        let _ = fs::remove_file(&link);
        symlink(format!("../../devices/virtual/block/{DEVICE}"), &link).expect("symlink");
        if let Some((commits, ineligible)) = counters {
            self.write(
                &format!("proc/fs/ext4/{DEVICE}/fc_info"),
                fc_info(commits, ineligible),
            );
        }
    }

    /// [`OVL_ROOT`] on an overlay at [`OVL_POINT`] with the super options
    /// `options`; its upper directory [`UPPER`] on `backing`. A mark made
    /// in the root appears in [`UPPER_ROOT`].
    fn on_overlay(&self, options: &str, backing: Option<&str>, counters: Option<(u64, u64)>) {
        let (major, minor) = STACK_DEV;
        self.stacked(
            format!(
                "70 1 {major}:{minor} / {OVL_POINT} rw,relatime shared:9 - overlay overlay {options}\n"
            ),
            backing,
            counters,
        );
        set_stat(OVL_ROOT, STACK_DEV, 11);
        set_stat(UPPER_ROOT, BACK_DEV, 12);
        reset_mark(Some(Path::new(UPPER_ROOT)), None);
    }

    /// [`ECR_ROOT`] on ecryptfs at [`ECR_POINT`] with the source `source`;
    /// its lower directory [`LOWER`] on `backing`, with the inode of the
    /// mount point (`ecryptfs_getattr` reports the lower inode's number).
    fn on_ecryptfs(&self, source: &str, backing: Option<&str>, counters: Option<(u64, u64)>) {
        let (major, minor) = STACK_DEV;
        self.stacked(
            format!(
                "72 1 {major}:{minor} / {ECR_POINT} rw,relatime shared:11 - ecryptfs {source} \
                 rw,ecryptfs_sig=0123456789abcdef,ecryptfs_cipher=aes,ecryptfs_key_bytes=16\n"
            ),
            backing,
            counters,
        );
        set_stat(ECR_ROOT, STACK_DEV, 21);
        set_stat(ECR_POINT, STACK_DEV, 4242);
        set_stat(LOWER, BACK_DEV, 4242);
        // ecryptfs reports its lower file system's id.
        set_fs_id(ECR_POINT, Ok(LOWER_ID));
        set_fs_id(LOWER, Ok(LOWER_ID));
        reset_mark(None, None);
        reset_lower(Ok(LowerVerdict::Proved));
    }

    fn stack_check(
        &self,
        root: &str,
        host: HostOverrides,
        probes: u32,
    ) -> Result<Option<Overridden>, HostGap> {
        root_file_system(&self.sources(), Path::new(root), host, probes)
    }
}

fn fast_commit_override() -> HostOverrides {
    HostOverrides {
        allow_ext4_fast_commit: true,
        ..HostOverrides::default()
    }
}

/// The text of the gap the override let through.
fn overridden_text(result: Result<Option<Overridden>, HostGap>) -> String {
    match result {
        Ok(Some(o @ Overridden::Host(HostGap::Ext4FastCommit { .. }))) => o.to_string(),
        other => panic!("not overridden: {other:?}"),
    }
}

#[test]
fn mountinfo_lines_decode() {
    // Escapes in the mount root, the mount point and the source; the
    // options stay as printed; optional fields before the separator.
    let text: &[u8] = b"70 1 0:77 /a\\040b /mnt/x\\134y rw,relatime shared:9 master:3 - overlay \
                        over\\043lay rw,lowerdir=/l,upperdir=/u\\054v,workdir=/w\n\
                        71 1 8:1 / /srv rw - ext4 /dev/sda1 rw";
    let lines = mount_lines(text, 0, 77).expect("decoded");
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].root, Path::new("/a b"));
    assert_eq!(lines[0].point, Path::new("/mnt/x\\y"));
    assert_eq!(lines[0].kind, b"overlay");
    assert_eq!(lines[0].source, b"over#lay");
    assert_eq!(
        lines[0].options,
        b"rw,lowerdir=/l,upperdir=/u\\054v,workdir=/w"
    );
    // A last line without a newline.
    let lines = mount_lines(text, 8, 1).expect("decoded");
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].point, Path::new("/srv"));
    assert_eq!(lines[0].source, b"/dev/sda1");
    // No line of the device.
    assert!(mount_lines(text, 8, 2).expect("decoded").is_empty());
    // A byte above 0x7f stays a byte, escaped or raw (ADR-063): the kernel
    // prints it raw, in every field of the asked device.
    let lines = mount_lines(b"70 1 0:77 / /m\\377 rw - overlay s rw\n", 0, 77).expect("decoded");
    assert_eq!(lines[0].point.as_os_str().as_bytes(), b"/m\xff");
    let lines = mount_lines(
        b"70 1 0:77 /r\xff /m\x80 rw - fuse.s\xff src\xfe rw,user_id=1000,x=\xff\n",
        0,
        77,
    )
    .expect("decoded");
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].root.as_os_str().as_bytes(), b"/r\xff");
    assert_eq!(lines[0].point.as_os_str().as_bytes(), b"/m\x80");
    assert_eq!(lines[0].kind, b"fuse.s\xff");
    assert_eq!(lines[0].source, b"src\xfe");
    assert_eq!(lines[0].options, b"rw,user_id=1000,x=\xff");
    // Lines end at `\n` only: a `\r` before it stays a byte of the last
    // field, and one inside a field stays where it is.
    let lines = mount_lines(b"70 1 0:77 / /m\rn rw - tmpfs s rw\r\n", 0, 77).expect("decoded");
    assert_eq!(lines[0].point.as_os_str().as_bytes(), b"/m\rn");
    assert_eq!(lines[0].options, b"rw\r");
    // Lines of other devices that are not UTF-8, cut short or hold a
    // malformed escape are not looked at, first, inside and last, the
    // last one without a newline; the asked device's line still is.
    let mixed: &[u8] = b"20 1 0:20 /\xff /a\xff rw - tmpfs\xff s rw\n\
                         21 1 0:21 / /cut\xff rw\n\
                         70 1 0:77 / /m\xff rw - tmpfs s rw\n\
                         22 1 0:22 / /bad\\400\xff rw - tmpfs s rw\n\
                         23 1 0:23 / /z\xff rw - fuse.\xff s\xff rw";
    let lines = mount_lines(mixed, 0, 77).expect("decoded");
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].point.as_os_str().as_bytes(), b"/m\xff");
    // The last line, not UTF-8 and without a newline, of the asked device.
    let lines = mount_lines(mixed, 0, 23).expect("decoded");
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].kind, b"fuse.\xff");
    // Every malformed escape is an error, never a panic: in the middle, at
    // the end of a line, and at the end of the text, also beside a byte
    // that is not UTF-8.
    for bad in [
        b"\\400".as_slice(),
        b"\\9",
        b"\\0",
        b"\\04",
        b"\\",
        b"\\000",
        b"\\0a1",
        b"\\x41",
        b"\\8000",
        b"\xff\\400",
        b"\\\xff",
        b"\\0\xff",
    ] {
        let fill = |before: &[u8], after: &[u8]| {
            let mut text = before.to_vec();
            text.extend_from_slice(bad);
            text.extend_from_slice(after);
            text
        };
        for text in [
            fill(b"70 1 0:77 / /m", b" rw - overlay s rw\n"),
            fill(b"70 1 0:77 / /m rw - overlay s", b" rw\n"),
            fill(b"70 1 0:77 /r", b" /m rw - overlay s rw"),
            fill(b"70 1 0:77 / /m rw - overlay s", b""),
            fill(b"70 1 0:77 / /m rw - fuse.x", b" s rw"),
        ] {
            assert!(
                mount_lines(&text, 0, 77).is_err(),
                "{:?}",
                text.escape_ascii()
            );
        }
        assert!(
            unescape(&fill(b"a", b"")).is_err(),
            "{:?}",
            bad.escape_ascii()
        );
    }
    // Lines cut short: no type, no source, no options; also where the
    // line is not UTF-8.
    for short in [
        b"70 1 0:77 / /m rw -\n".as_slice(),
        b"70 1 0:77 / /m rw\n",
        b"70 1 0:77 / /m rw - overlay\n",
        b"70 1 0:77 / /m rw - overlay overlay\n",
        b"70 1 0:77\n",
        b"70 1 0:77 / /m\xff rw\n",
        b"70 1 0:77 / /m rw - fuse.\xff",
    ] {
        assert!(
            mount_lines(short, 0, 77).is_err(),
            "{:?}",
            short.escape_ascii()
        );
    }
    assert_eq!(
        unescape(b"a\\054b\\040c\\134d\\043e"),
        Ok(b"a,b c\\d#e".to_vec())
    );
    assert_eq!(unescape(b""), Ok(Vec::new()));
}

#[test]
fn octal_unescape_round_trips_every_byte() {
    // The sets seq_show_option escapes in a name and in a value, mangle()
    // in a source, and seq_path/seq_dentry in a root and a mount point.
    let sets: [&[u8]; 4] = [b",= \t\n\\", b", \t\n\\", b" \t\n\\#", b" \t\n\\"];
    for b in 1..=255u8 {
        assert_eq!(
            unescape(format!("\\{b:03o}").as_bytes()),
            Ok(vec![b]),
            "{b}"
        );
        // Every byte as the kernel prints it, raw or escaped, 0x80 to
        // 0xff included (ADR-063).
        for set in sets {
            let printed = kernel_escape(&[b'/', b, b'x'], set);
            assert_eq!(
                unescape(&printed),
                Ok(vec![b'/', b, b'x']),
                "{b} as {:?}",
                printed.escape_ascii()
            );
        }
    }
    let all: Vec<u8> = (1..=255u8).collect();
    let printed = kernel_escape(&all, &all);
    assert_eq!(unescape(&printed), Ok(all.clone()));
    // Raw, every byte but `\`, which the kernel always escapes.
    let raw: Vec<u8> = all.iter().copied().filter(|b| *b != b'\\').collect();
    assert_eq!(unescape(&raw), Ok(raw.clone()));
    assert!(unescape(b"\\000").is_err());
}

#[test]
fn overlay_upperdir_option() {
    assert_eq!(
        overlay_upper(b"rw,lowerdir=/l,upperdir=/u,workdir=/w"),
        Ok(Some(b"/u".to_vec()))
    );
    // The value decoded: an escaped comma and blank, and `=` kept.
    assert_eq!(
        overlay_upper(b"rw,upperdir=/a\\054b\\040c=d,workdir=/w"),
        Ok(Some(b"/a,b c=d".to_vec()))
    );
    // The key compared after decoding.
    assert_eq!(
        overlay_upper(b"rw,upper\\144ir=/u"),
        Ok(Some(b"/u".to_vec()))
    );
    // A value that is not UTF-8 stays bytes (ADR-063).
    assert_eq!(
        overlay_upper(b"rw,upperdir=/u\xff,workdir=/w\xfe"),
        Ok(Some(b"/u\xff".to_vec()))
    );
    // An empty value is a value (refused later: not absolute).
    assert_eq!(overlay_upper(b"rw,upperdir="), Ok(Some(Vec::new())));
    // None, and look-alike keys, are not the option.
    for options in [
        "rw,lowerdir=/l",
        "ro,lowerdir=/l:/m",
        "rw,upp\u{435}rdir=/u",
        "rw,upperdir\u{200b}=/u",
        "rw,upperdir\\040=/u",
        "rw,xupperdir=/u",
        "rw,upperdir+=/u",
        "rw,UPPERDIR=/u",
    ] {
        assert_eq!(overlay_upper(options.as_bytes()), Ok(None), "{options:?}");
    }
    assert_eq!(overlay_upper(b"rw,upperdir\xff=/u"), Ok(None));
    // Twice, without a value, or with a malformed escape.
    for options in [
        "rw,upperdir=/u,upperdir=/u",
        "rw,upperdir=/u,upperdir=/v",
        "rw,upperdir",
        "rw,upperdir=/u\\400",
        "rw,upperdir=/u\\",
    ] {
        assert!(overlay_upper(options.as_bytes()).is_err(), "{options:?}");
    }
}

/// An overlay whose upper directory is on ext4 with fast commits refuses:
/// at once where the counters moved, else after the probe that moves
/// them, each probe through the root. One mark per check.
#[test]
fn stacked_overlay_fast_commit_refuses() {
    let f = Fixture::new("st-ovl-fc");
    f.on_overlay(OVL_OPTS, Some("ext4"), Some((0, 1)));
    reset_probe(None, None, false);
    let text = ext4_gap_text(f.stack_check(OVL_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES));
    assert_eq!(probe_calls(), 0);
    assert_eq!(
        mark_calls(),
        vec![(PathBuf::from(OVL_ROOT), PathBuf::from(UPPER_ROOT))]
    );
    assert!(
        text.contains(&format!(
            "the adapter root {OVL_ROOT} is on overlay, whose upper directory {UPPER} is on ext4 \
             with fast commits"
        )) && text.contains(DEVICE)
            && text.contains("0 commits and 1 ineligible")
            && text.contains("overlayfs or ecryptfs"),
        "{text}"
    );
    for moves_on in 1..=FAST_COMMIT_PROBES {
        let f = Fixture::new("st-ovl-fc");
        f.on_overlay(OVL_OPTS, Some("ext4"), Some((0, 0)));
        reset_probe(Some(moves_on), Some(f.fc_info_path()), false);
        ext4_gap_text(f.stack_check(OVL_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES));
        assert_eq!(probe_calls(), moves_on);
        assert_eq!(
            probe_roots(),
            vec![PathBuf::from(OVL_ROOT); moves_on as usize]
        );
        assert_eq!(mark_calls().len(), 1);
    }
    // ext2 and ext3 on the ext4 driver too.
    for kind in ["ext2", "ext3"] {
        let f = Fixture::new("st-ovl-fc");
        f.on_overlay(OVL_OPTS, Some(kind), Some((4, 0)));
        let text = ext4_gap_text(f.stack_check(OVL_ROOT, HostOverrides::default(), 0));
        assert!(
            text.contains(&format!("is on {kind} with fast commits")),
            "{text}"
        );
    }
    // The override lets it through, reported with the chain.
    let f = Fixture::new("st-ovl-fc");
    f.on_overlay(OVL_OPTS, Some("ext4"), Some((3, 1)));
    reset_probe(None, None, false);
    let said = overridden_text(f.stack_check(OVL_ROOT, fast_commit_override(), FAST_COMMIT_PROBES));
    assert!(
        said.starts_with("allow_ext4_fast_commit: ")
            && said.contains(&format!("is on overlay, whose upper directory {UPPER}")),
        "{said}"
    );
}

/// An overlay whose upper directory has no fast commits passes: after the
/// three probes on ext4, at once on another file system or a device
/// without a mountinfo line. One mark per check.
#[test]
fn stacked_overlay_without_fast_commit_passes() {
    let f = Fixture::new("st-ovl-nofc");
    f.on_overlay(OVL_OPTS, Some("ext4"), Some((0, 0)));
    reset_probe(None, None, false);
    assert_eq!(
        f.stack_check(OVL_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES),
        Ok(None)
    );
    assert_eq!(probe_calls(), FAST_COMMIT_PROBES);
    assert_eq!(probe_roots(), vec![PathBuf::from(OVL_ROOT); 3]);
    assert_eq!(mark_calls().len(), 1);
    for backing in [
        Some("btrfs"),
        Some("xfs"),
        Some("tmpfs"),
        Some("f2fs"),
        None,
    ] {
        let f = Fixture::new("st-ovl-other");
        f.on_overlay(OVL_OPTS, backing, None);
        if backing.is_none() {
            // A btrfs subvolume: its device has no line, the mount over it
            // is btrfs (ADR-067, D2).
            cover(&f, "/bf-fixture/disk", "btrfs");
        }
        fs::remove_dir_all(f.path("sys")).expect("rm sys");
        reset_probe(None, None, false);
        assert_eq!(
            f.stack_check(OVL_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES),
            Ok(None),
            "{backing:?}"
        );
        assert_eq!(probe_calls(), 0, "{backing:?}");
        assert_eq!(mark_calls().len(), 1, "{backing:?}");
    }
}

/// A path from raw bytes.
fn raw_path(bytes: &[u8]) -> &Path {
    Path::new(OsStr::from_bytes(bytes))
}

/// An overlay at a mount point that is not UTF-8, with an upper directory
/// that is not UTF-8 either, on `backing`: the root is found below the
/// mount point and mapped into the upper directory byte for byte, and the
/// file system there is judged (ADR-063).
#[test]
fn stacked_root_at_a_non_utf8_mount_point() {
    let root = raw_path(b"/bf-fixture/s\xffrv/pods/root");
    let upper = raw_path(b"/bf-fixture/disk/up\xffper");
    let upper_root = raw_path(b"/bf-fixture/disk/up\xffper/pods/root");
    let setup = |f: &Fixture, backing: &[u8], counters| {
        let (major, minor) = STACK_DEV;
        let mut line = format!("70 1 {major}:{minor} / ").into_bytes();
        line.extend_from_slice(
            b"/bf-fixture/s\xffrv rw,relatime shared:9 - overlay overlay \
              rw,lowerdir=/bf-fixture/lower,upperdir=/bf-fixture/disk/up\xffper,\
              workdir=/bf-fixture/disk/work\n",
        );
        f.stacked(&line, Some(backing), counters);
        set_stat(root, STACK_DEV, 11);
        set_stat(upper_root, BACK_DEV, 12);
        reset_mark(Some(upper_root), None);
        reset_probe(None, None, false);
        root_file_system(
            &f.sources(),
            root,
            HostOverrides::default(),
            FAST_COMMIT_PROBES,
        )
    };
    let chain = format!(
        "the adapter root {} is on overlay, whose upper directory {}",
        root.display(),
        upper.display()
    );
    let f = Fixture::new("st-non-utf8");
    let text = ext4_gap_text(setup(&f, b"ext4", Some((1, 0))));
    assert!(
        text.contains(&chain) && text.contains("is on ext4 with fast commits"),
        "{text}"
    );
    let f = Fixture::new("st-non-utf8");
    assert_eq!(setup(&f, b"ext4", Some((0, 0))), Ok(None));
    assert_eq!(
        mark_calls(),
        vec![(root.to_path_buf(), upper_root.to_path_buf())]
    );
    assert_eq!(probe_calls(), FAST_COMMIT_PROBES);
    for (backing, class) in [
        (b"nfs4".as_slice(), "lists it as nodev"),
        (b"fuse.\xff", "a FUSE subtype"),
    ] {
        let f = Fixture::new("st-non-utf8");
        let text = ext4_gap_text(setup(&f, backing, None));
        assert!(
            text.contains("cannot be told") && text.contains(class),
            "{backing:?}: {text}"
        );
    }
}

/// ecryptfs whose lower directory is on ext4 with fast commits refuses,
/// with no overlay mark: its proof is its mount point's inode and file
/// system id, and a file found by inode number (the proof seam, ADR-067).
#[test]
fn stacked_ecryptfs_fast_commit_refuses() {
    let f = Fixture::new("st-ecr-fc");
    f.on_ecryptfs(LOWER, Some("ext4"), Some((2, 0)));
    reset_probe(None, None, false);
    let text = ext4_gap_text(f.stack_check(ECR_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES));
    assert!(
        text.contains(&format!(
            "the adapter root {ECR_ROOT} is on ecryptfs, whose lower directory {LOWER} is on \
             ext4 with fast commits"
        )),
        "{text}"
    );
    assert_eq!(probe_calls(), 0);
    assert_eq!(mark_calls(), vec![]);
    let f = Fixture::new("st-ecr-fc");
    f.on_ecryptfs(LOWER, Some("ext4"), Some((0, 0)));
    reset_probe(Some(2), Some(f.fc_info_path()), false);
    ext4_gap_text(f.stack_check(ECR_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES));
    assert_eq!(probe_roots(), vec![PathBuf::from(ECR_ROOT); 2]);
    assert_eq!(mark_calls(), vec![]);
    // A source with an escaped `#`.
    let f = Fixture::new("st-ecr-fc");
    f.on_ecryptfs("/bf-fixture/disk/a\\043b", Some("ext4"), Some((1, 0)));
    set_stat("/bf-fixture/disk/a#b", BACK_DEV, 4242);
    set_fs_id("/bf-fixture/disk/a#b", Ok(LOWER_ID));
    let text = ext4_gap_text(f.stack_check(ECR_ROOT, HostOverrides::default(), 0));
    assert!(
        text.contains("lower directory /bf-fixture/disk/a#b is on ext4"),
        "{text}"
    );
    let said = overridden_text(f.stack_check(ECR_ROOT, fast_commit_override(), 0));
    assert!(
        said.contains("is on ecryptfs, whose lower directory"),
        "{said}"
    );
}

#[test]
fn stacked_ecryptfs_without_fast_commit_passes() {
    let f = Fixture::new("st-ecr-nofc");
    f.on_ecryptfs(LOWER, Some("ext4"), Some((0, 0)));
    reset_probe(None, None, false);
    assert_eq!(
        f.stack_check(ECR_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES),
        Ok(None)
    );
    assert_eq!(probe_calls(), FAST_COMMIT_PROBES);
    reset_probe(None, None, false);
    assert_eq!(
        f.stack_check(ECR_ROOT, HostOverrides::default(), 0),
        Ok(None)
    );
    assert_eq!(probe_calls(), 0);
    assert_eq!(mark_calls(), vec![]);
    for backing in [Some("xfs"), Some("btrfs"), None] {
        let f = Fixture::new("st-ecr-other");
        f.on_ecryptfs(LOWER, backing, None);
        if backing.is_none() {
            cover(&f, "/bf-fixture/disk", "btrfs");
        }
        reset_probe(None, None, false);
        assert_eq!(
            f.stack_check(ECR_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES),
            Ok(None),
            "{backing:?}"
        );
        assert_eq!(probe_calls(), 0, "{backing:?}");
    }
}

/// The directory the mark looks in for `root` on an overlay of device
/// [`STACK_DEV`] with the `(mount root, mount point)` lines `lines`, both
/// as the kernel prints them.
fn mark_dir(lines: &[(&str, &str)], root: &str) -> PathBuf {
    let f = Fixture::new("st-map");
    let (major, minor) = STACK_DEV;
    let text: String = lines
        .iter()
        .enumerate()
        .map(|(i, (mount_root, point))| {
            format!(
                "{} 1 {major}:{minor} {mount_root} {point} rw - overlay overlay {OVL_OPTS}\n",
                70 + i
            )
        })
        .collect();
    f.stacked(&text, Some("xfs"), None);
    set_stat(root, STACK_DEV, 11);
    reset_mark(None, None);
    let _ = f.stack_check(root, HostOverrides::default(), 0);
    let calls = mark_calls();
    assert_eq!(calls.len(), 1, "{lines:?} {root}: {calls:?}");
    assert_eq!(calls[0].0, Path::new(root));
    calls[0].1.clone()
}

#[test]
fn stacked_overlay_maps_root_into_upper() {
    // An overlay at `/` (a live system).
    assert_eq!(
        mark_dir(&[("/", "/")], OVL_ROOT),
        Path::new("/bf-fixture/disk/upper/bf-fixture/srv/pods/root")
    );
    // A bind of a subdirectory of the overlay.
    assert_eq!(
        mark_dir(&[("/sub", OVL_POINT)], OVL_ROOT),
        Path::new("/bf-fixture/disk/upper/sub/pods/root")
    );
    // The root is the mount point.
    assert_eq!(mark_dir(&[("/", OVL_POINT)], OVL_POINT), Path::new(UPPER));
    // A mount point and a mount root with escaped blanks.
    assert_eq!(
        mark_dir(&[("/s\\040t", "/bf-fixture/a\\040b")], "/bf-fixture/a b/r"),
        Path::new("/bf-fixture/disk/upper/s t/r")
    );
    // Components, not strings: `/srv/a` does not hold `/srv/ab`.
    assert_eq!(
        mark_dir(
            &[("/x", "/bf-fixture/srv/a"), ("/", "/bf-fixture/srv")],
            "/bf-fixture/srv/ab/r"
        ),
        Path::new("/bf-fixture/disk/upper/ab/r")
    );
    // The deepest of three nested lines, wherever it is listed.
    let nested = [
        ("/p", "/bf-fixture/srv"),
        ("/q", "/bf-fixture/srv/a/b"),
        ("/", "/"),
    ];
    assert_eq!(
        mark_dir(&nested, "/bf-fixture/srv/a/b/c"),
        Path::new("/bf-fixture/disk/upper/q/c")
    );
    assert_eq!(
        mark_dir(&nested, "/bf-fixture/srv/a/c"),
        Path::new("/bf-fixture/disk/upper/p/a/c")
    );
}

/// An overlay without an upper layer is read-only (the kernel forces it):
/// it passes with no mark and no probe.
#[test]
fn stacked_read_only_overlay_without_upper_passes() {
    let f = Fixture::new("st-ro");
    f.on_overlay(
        "ro,relatime,lowerdir=/bf-fixture/l1:/bf-fixture/l2",
        Some("ext4"),
        Some((5, 5)),
    );
    reset_probe(None, None, false);
    assert_eq!(
        f.stack_check(OVL_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES),
        Ok(None)
    );
    assert_eq!(probe_calls(), 0);
    assert_eq!(mark_calls(), vec![]);
}

/// Every stacked root whose backing directory cannot be found or proved
/// refuses as "cannot be told", naming the stacking type; the override
/// lets each through, reported.
#[test]
fn stacked_cannot_tell_refuses() {
    type Setup = fn(&Fixture) -> &'static str;
    // (what, the stacking type named, the reason, the setup)
    fn overlay(f: &Fixture, options: &str) -> &'static str {
        f.on_overlay(options, Some("ext4"), Some((0, 0)));
        OVL_ROOT
    }
    let cases: Vec<(&str, &str, &str, Setup)> = vec![
        (
            "a rw overlay without upperdir=",
            "overlay",
            "no upperdir= option and is not read-only",
            |f| overlay(f, "rw,lowerdir=/bf-fixture/l"),
        ),
        (
            "a Cyrillic e in the key",
            "overlay",
            "no upperdir= option and is not read-only",
            |f| overlay(f, "rw,upp\u{435}rdir=/bf-fixture/disk/upper,workdir=/w"),
        ),
        (
            "a zero-width space after the key",
            "overlay",
            "no upperdir= option and is not read-only",
            |f| overlay(f, "rw,upperdir\u{200b}=/bf-fixture/disk/upper,workdir=/w"),
        ),
        (
            "an escaped blank after the key",
            "overlay",
            "no upperdir= option and is not read-only",
            |f| overlay(f, "rw,upperdir\\040=/bf-fixture/disk/upper,workdir=/w"),
        ),
        (
            "a prefix before the key",
            "overlay",
            "no upperdir= option and is not read-only",
            |f| overlay(f, "rw,xupperdir=/bf-fixture/disk/upper,workdir=/w"),
        ),
        (
            "a sign after the key",
            "overlay",
            "no upperdir= option and is not read-only",
            |f| overlay(f, "rw,upperdir+=/bf-fixture/disk/upper,workdir=/w"),
        ),
        (
            "a relative upperdir",
            "overlay",
            "is not an absolute path",
            |f| overlay(f, "rw,upperdir=upper,workdir=/w"),
        ),
        ("upperdir ./", "overlay", "is not an absolute path", |f| {
            overlay(f, "rw,upperdir=./u,workdir=/w")
        }),
        ("upperdir ../", "overlay", "is not an absolute path", |f| {
            overlay(f, "rw,upperdir=../u,workdir=/w")
        }),
        ("upperdir ~/", "overlay", "is not an absolute path", |f| {
            overlay(f, "rw,upperdir=~/u,workdir=/w")
        }),
        (
            "an empty upperdir",
            "overlay",
            "is not an absolute path",
            |f| overlay(f, "rw,upperdir=,workdir=/w"),
        ),
        ("upperdir twice", "overlay", "upperdir= twice", |f| {
            overlay(
                f,
                "rw,upperdir=/bf-fixture/disk/upper,upperdir=/bf-fixture/disk/upper",
            )
        }),
        (
            "a backslash in upperdir",
            "overlay",
            "which the kernel unescaped before its lookup",
            |f| overlay(f, "rw,upperdir=/bf-fixture/disk/up\\134per,workdir=/w"),
        ),
        (
            "a malformed escape in upperdir",
            "overlay",
            "not an octal escape",
            |f| overlay(f, "rw,upperdir=/bf-fixture/disk/up\\400per,workdir=/w"),
        ),
        (
            "a removed descriptor layer",
            "overlay",
            "did not appear",
            |f| {
                overlay(
                    f,
                    "rw,upperdir=/bf-fixture/disk/upper\\040(deleted),workdir=/w",
                )
            },
        ),
        ("a stale upperdir", "overlay", "did not appear", |f| {
            overlay(f, "rw,upperdir=/bf-fixture/disk/old,workdir=/w")
        }),
        (
            "a missing upper directory",
            "overlay",
            "did not appear",
            |f| {
                let root = overlay(f, OVL_OPTS);
                reset_mark(None, None);
                root
            },
        ),
        (
            "an upper directory that cannot be searched",
            "overlay",
            "a file made in the root to find in",
            |f| {
                let root = overlay(f, OVL_OPTS);
                reset_mark(
                    Some(Path::new(UPPER_ROOT)),
                    Some(ErrorKind::PermissionDenied),
                );
                root
            },
        ),
        (
            "a mark that cannot be made",
            "overlay",
            "a file made in the root to find in",
            |f| {
                let root = overlay(f, OVL_OPTS);
                reset_mark(Some(Path::new(UPPER_ROOT)), Some(ErrorKind::StorageFull));
                root
            },
        ),
        (
            "an upper directory that cannot be stat'ed",
            "overlay",
            "cannot be looked at",
            |f| {
                let root = overlay(f, OVL_OPTS);
                fail_stat(UPPER_ROOT, ErrorKind::PermissionDenied);
                root
            },
        ),
        (
            "lines that disagree on the type",
            "overlay",
            "name the types overlay and aufs",
            |f| {
                let root = overlay(f, OVL_OPTS);
                let (major, minor) = STACK_DEV;
                append_line(
                    f,
                    format!("80 1 {major}:{minor} / /bf-fixture/b rw - aufs none rw"),
                );
                root
            },
        ),
        (
            "lines that disagree on the source",
            "overlay",
            "disagree on the source or the options",
            |f| {
                let root = overlay(f, OVL_OPTS);
                let (major, minor) = STACK_DEV;
                append_line(
                    f,
                    format!("80 1 {major}:{minor} / /bf-fixture/b rw - overlay other {OVL_OPTS}"),
                );
                root
            },
        ),
        (
            "lines that disagree on the options",
            "overlay",
            "disagree on the source or the options",
            |f| {
                let root = overlay(f, OVL_OPTS);
                let (major, minor) = STACK_DEV;
                append_line(
                    f,
                    format!(
                        "80 1 {major}:{minor} / /bf-fixture/b rw - overlay overlay \
                     rw,upperdir=/bf-fixture/disk/old"
                    ),
                );
                root
            },
        ),
        (
            "no line holds the root",
            "overlay",
            "has a mount point that holds it",
            |f| {
                overlay(f, OVL_OPTS);
                set_stat("/bf-fixture/elsewhere/root", STACK_DEV, 13);
                "/bf-fixture/elsewhere/root"
            },
        ),
        (
            "one mount point, two mount roots",
            "overlay",
            "have the mount roots",
            |f| {
                let root = overlay(f, OVL_OPTS);
                let (major, minor) = STACK_DEV;
                append_line(
                    f,
                    format!(
                        "80 70 {major}:{minor} /sub {OVL_POINT} rw - overlay overlay {OVL_OPTS}"
                    ),
                );
                root
            },
        ),
        (
            "an upper directory on overlay",
            "overlay",
            "lists it as nodev",
            |f| {
                f.on_overlay(OVL_OPTS, Some("overlay"), None);
                OVL_ROOT
            },
        ),
        (
            "an upper directory on ecryptfs",
            "overlay",
            "lists it as nodev",
            |f| {
                f.on_overlay(OVL_OPTS, Some("ecryptfs"), None);
                OVL_ROOT
            },
        ),
        (
            "an upper directory on aufs",
            "overlay",
            "lists it as nodev",
            |f| {
                f.on_overlay(OVL_OPTS, Some("aufs"), None);
                OVL_ROOT
            },
        ),
        (
            "a root on aufs",
            "aufs",
            "whose lower file system this check does not resolve",
            |f| {
                let (major, minor) = STACK_DEV;
                f.stacked(
                    format!("70 1 {major}:{minor} / {OVL_POINT} rw - aufs none rw,br:/a=rw\n"),
                    Some("ext4"),
                    Some((0, 0)),
                );
                set_stat(OVL_ROOT, STACK_DEV, 11);
                OVL_ROOT
            },
        ),
        (
            "a root on shiftfs",
            "shiftfs",
            "whose lower file system this check does not resolve",
            |f| {
                let (major, minor) = STACK_DEV;
                f.stacked(
                    format!("70 1 {major}:{minor} / {OVL_POINT} rw - shiftfs /a rw\n"),
                    Some("ext4"),
                    Some((0, 0)),
                );
                set_stat(OVL_ROOT, STACK_DEV, 11);
                OVL_ROOT
            },
        ),
        (
            "a relative ecryptfs source",
            "ecryptfs",
            "is not an absolute path",
            |f| {
                f.on_ecryptfs("private", Some("ext4"), Some((0, 0)));
                ECR_ROOT
            },
        ),
        (
            "an ecryptfs source of none",
            "ecryptfs",
            "is not an absolute path",
            |f| {
                f.on_ecryptfs("none", Some("ext4"), Some((0, 0)));
                ECR_ROOT
            },
        ),
        (
            "no ecryptfs line with the mount root /",
            "ecryptfs",
            "has the mount root /",
            |f| {
                let (major, minor) = STACK_DEV;
                f.stacked(
                    format!("72 1 {major}:{minor} /sub {ECR_POINT} rw - ecryptfs {LOWER} rw\n"),
                    Some("ext4"),
                    Some((0, 0)),
                );
                set_stat(ECR_ROOT, STACK_DEV, 21);
                set_stat(ECR_POINT, STACK_DEV, 4242);
                set_stat(LOWER, BACK_DEV, 4242);
                ECR_ROOT
            },
        ),
        (
            "an inode that does not match",
            "ecryptfs",
            "is not this mount's lower directory now",
            |f| {
                f.on_ecryptfs(LOWER, Some("ext4"), Some((0, 0)));
                set_stat(LOWER, BACK_DEV, 4243);
                ECR_ROOT
            },
        ),
        (
            "a mount point on another device",
            "ecryptfs",
            "is not this mount's lower directory now",
            |f| {
                f.on_ecryptfs(LOWER, Some("ext4"), Some((0, 0)));
                set_stat(ECR_POINT, BACK_DEV, 4242);
                ECR_ROOT
            },
        ),
        (
            "a source that cannot be stat'ed",
            "ecryptfs",
            "it cannot be looked at",
            |f| {
                f.on_ecryptfs(LOWER, Some("ext4"), Some((0, 0)));
                fail_stat(LOWER, ErrorKind::NotFound);
                ECR_ROOT
            },
        ),
        (
            "ecryptfs lines that disagree on the source",
            "ecryptfs",
            "disagree on the source or the options",
            |f| {
                f.on_ecryptfs(LOWER, Some("ext4"), Some((0, 0)));
                let (major, minor) = STACK_DEV;
                append_line(
                    f,
                    format!("80 1 {major}:{minor} / /bf-fixture/b rw - ecryptfs /bf-fixture/x rw"),
                );
                ECR_ROOT
            },
        ),
        (
            "a lower directory on overlay",
            "ecryptfs",
            "lists it as nodev",
            |f| {
                f.on_ecryptfs(LOWER, Some("overlay"), None);
                ECR_ROOT
            },
        ),
        // A mirror over the upper directory's path, made after the
        // overlay: the mark shows through it (review run 1 of #190).
        (
            "an upper directory under bindfs",
            "fuse.bindfs",
            "a FUSE subtype",
            |f| {
                f.on_overlay(OVL_OPTS, Some("fuse.bindfs"), Some((2, 0)));
                OVL_ROOT
            },
        ),
        (
            "an upper directory under fuse-overlayfs",
            "fuse.fuse-overlayfs",
            "a FUSE subtype",
            |f| {
                f.on_overlay(OVL_OPTS, Some("fuse.fuse-overlayfs"), Some((2, 0)));
                OVL_ROOT
            },
        ),
        (
            "an upper directory on fuse",
            "fuse",
            "lists it as nodev",
            |f| {
                f.on_overlay(OVL_OPTS, Some("fuse"), None);
                OVL_ROOT
            },
        ),
        (
            "an upper directory on fuseblk",
            "fuseblk",
            "served by a user-space daemon",
            |f| {
                f.on_overlay(OVL_OPTS, Some("fuseblk"), None);
                OVL_ROOT
            },
        ),
        (
            "an upper directory on nfs4",
            "nfs4",
            "lists it as nodev",
            |f| {
                f.on_overlay(OVL_OPTS, Some("nfs4"), None);
                OVL_ROOT
            },
        ),
        (
            "an upper directory on virtiofs",
            "virtiofs",
            "lists it as nodev",
            |f| {
                f.on_overlay(OVL_OPTS, Some("virtiofs"), None);
                OVL_ROOT
            },
        ),
        ("an upper directory on 9p", "9p", "lists it as nodev", |f| {
            f.on_overlay(OVL_OPTS, Some("9p"), None);
            OVL_ROOT
        }),
        (
            "an upper directory on cifs",
            "cifs",
            "lists it as nodev",
            |f| {
                f.on_overlay(OVL_OPTS, Some("cifs"), None);
                OVL_ROOT
            },
        ),
        (
            "a lower directory under bindfs",
            "fuse.bindfs",
            "a FUSE subtype",
            |f| {
                f.on_ecryptfs(LOWER, Some("fuse.bindfs"), None);
                ECR_ROOT
            },
        ),
        (
            "a lower directory on nfs",
            "nfs",
            "lists it as nodev",
            |f| {
                f.on_ecryptfs(LOWER, Some("nfs"), None);
                ECR_ROOT
            },
        ),
        // OrangeFS registers as `pvfs2` (ADR-063 D4).
        (
            "an upper directory on pvfs2",
            "pvfs2",
            "lists it as nodev",
            |f| {
                f.on_overlay(OVL_OPTS, Some("pvfs2"), None);
                OVL_ROOT
            },
        ),
        (
            "a lower directory on pvfs2",
            "pvfs2",
            "lists it as nodev",
            |f| {
                f.on_ecryptfs(LOWER, Some("pvfs2"), None);
                ECR_ROOT
            },
        ),
        // Another file system over the source path whose root has the
        // same inode number (review run 1 of #190): ext4 roots are 2.
        (
            "a source with the inode on another file system",
            "ecryptfs",
            "reports the file system id 0x5d1c77a093e40b12 and the source 0x1111, so the source \
             is not this mount's lower directory now",
            |f| {
                f.on_ecryptfs(LOWER, Some("xfs"), None);
                set_stat(ECR_POINT, STACK_DEV, 2);
                set_stat(LOWER, BACK_DEV, 2);
                set_fs_id(LOWER, Ok(0x1111));
                ECR_ROOT
            },
        ),
        (
            "a mount point without a file system id",
            "ecryptfs",
            "reports no file system id (0)",
            |f| {
                f.on_ecryptfs(LOWER, Some("ext4"), Some((0, 0)));
                set_fs_id(ECR_POINT, Ok(0));
                set_fs_id(LOWER, Ok(0));
                ECR_ROOT
            },
        ),
        (
            "a mount point whose file system id cannot be read",
            "ecryptfs",
            "the file system id of /bf-fixture/home cannot be read",
            |f| {
                f.on_ecryptfs(LOWER, Some("ext4"), Some((0, 0)));
                set_fs_id(ECR_POINT, Err(ErrorKind::PermissionDenied));
                ECR_ROOT
            },
        ),
        (
            "a source whose file system id cannot be read",
            "ecryptfs",
            "its file system id cannot be read",
            |f| {
                f.on_ecryptfs(LOWER, Some("ext4"), Some((0, 0)));
                set_fs_id(LOWER, Err(ErrorKind::NotFound));
                ECR_ROOT
            },
        ),
        // `mount -t ecryptfs /d /d`: the source path is the mount itself
        // (review run 1 of #190).
        (
            "ecryptfs mounted over its own lower directory",
            "ecryptfs",
            "the path reaches this ecryptfs mount itself, so the lower directory is hidden \
             under the mount",
            |f| {
                f.on_ecryptfs(ECR_POINT, Some("ext4"), Some((0, 0)));
                set_fs_id(ECR_POINT, Ok(LOWER_ID));
                ECR_ROOT
            },
        ),
    ];
    for (what, kind, reason, setup) in cases {
        let f = Fixture::new("st-unknown");
        let root = setup(&f);
        reset_probe(None, None, false);
        let text = ext4_gap_text(f.stack_check(root, HostOverrides::default(), FAST_COMMIT_PROBES));
        assert!(
            text.contains("cannot be told")
                && text.contains(root)
                && text.contains(kind)
                && text.contains(reason),
            "{what}: {text}"
        );
        // The self-mount has no second level, and its refusal says none.
        if reason.contains("hidden under the mount") {
            assert!(!text.contains("stacking"), "{what}: {text}");
        }
        assert_eq!(
            probe_calls(),
            0,
            "{what}: no probe on a root that cannot be told"
        );
        let said = overridden_text(f.stack_check(root, fast_commit_override(), FAST_COMMIT_PROBES));
        assert!(
            said.contains("cannot be told") && said.contains(kind),
            "{what}: {said}"
        );
    }
}

fn append_line(f: &Fixture, line: impl AsRef<[u8]>) {
    let mut text = fs::read(f.path("proc/self/mountinfo")).expect("read");
    text.extend_from_slice(line.as_ref());
    text.push(b'\n');
    f.write("proc/self/mountinfo", &text);
}

/// A mount at `point` of type `kind` on a device of its own, appended to
/// the fixture's mountinfo.
fn cover(f: &Fixture, point: &str, kind: &str) {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let minor = NEXT.fetch_add(1, Ordering::Relaxed);
    append_line(
        f,
        format!("90 1 4092:{minor} / {point} rw - {kind} none rw"),
    );
}

/// At `create` (no probe) an overlay root is marked once and its upper's
/// counters read; a plain root is not marked, at `new` or `create`.
#[test]
fn stacked_create_marks_without_probe() {
    let f = Fixture::new("st-create");
    f.on_overlay(OVL_OPTS, Some("ext4"), Some((0, 0)));
    reset_probe(None, None, false);
    assert_eq!(
        f.stack_check(OVL_ROOT, HostOverrides::default(), 0),
        Ok(None)
    );
    assert_eq!(
        f.stack_check(OVL_ROOT, HostOverrides::default(), 0),
        Ok(None)
    );
    assert_eq!(probe_calls(), 0);
    assert_eq!(mark_calls().len(), 2, "one mark per check");
    fs::write(f.fc_info_path(), fc_info(1, 0)).expect("move the counters");
    reset_mark(Some(Path::new(UPPER_ROOT)), None);
    ext4_gap_text(f.stack_check(OVL_ROOT, HostOverrides::default(), 0));
    assert_eq!(probe_calls(), 0);
    assert_eq!(mark_calls().len(), 1);
    // A plain root: no mark at `new` or at `create`.
    for kind in ["ext4", "xfs"] {
        let f = Fixture::new("st-create-plain");
        f.on(kind, Some((0, 0)));
        reset_mark(None, None);
        reset_probe(None, None, false);
        assert_eq!(f.root_check(HostOverrides::default(), 0), Ok(None));
        assert_eq!(probe_calls(), 0);
        assert_eq!(
            f.root_check(HostOverrides::default(), FAST_COMMIT_PROBES),
            Ok(None)
        );
        assert_eq!(probe_calls(), if kind == "ext4" { 3 } else { 0 });
        assert_eq!(mark_calls(), vec![], "{kind}");
    }
}

/// The real mark: seen in the root's own directory (directly or through a
/// symlink), not in another one or a missing one; an error where a lookup
/// or the create fails; and never a file left behind.
#[test]
fn mark_is_seen_only_in_its_own_directory() {
    let f = Fixture::new("mark");
    let root = f.path("r");
    let other = f.path("o");
    fs::create_dir(&root).expect("mkdir");
    fs::create_dir(&other).expect("mkdir");
    symlink(&root, f.path("link")).expect("symlink");
    fs::write(f.path("file"), "").expect("write");
    assert!(seen_as_itself(mark(&root, &root)));
    assert!(seen_as_itself(mark(&root, &f.path("link"))));
    assert_eq!(mark(&root, &other).expect("mark"), MarkSeen::Absent);
    assert_eq!(
        mark(&root, &f.path("missing")).expect("mark"),
        MarkSeen::Absent
    );
    // A lookup that fails after the create: ENOTDIR.
    assert!(mark(&root, &f.path("file")).is_err());
    // A create that fails.
    assert!(mark(&f.path("gone"), &root).is_err());
    if !running_as_root() {
        fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).expect("chmod");
        assert!(mark(&root, &root).is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("chmod");
    }
    for dir in [&root, &other] {
        assert_eq!(
            fs::read_dir(dir).expect("read_dir").count(),
            0,
            "{} is not empty",
            dir.display()
        );
    }
}

/// The mark was seen in the directory as the file the root made.
fn seen_as_itself(seen: io::Result<MarkSeen>) -> bool {
    matches!(
        seen.expect("mark"),
        MarkSeen::Seen { root_ino, backing_ino } if root_ino == backing_ino
    )
}

/// Concurrent checks of one root never collide on the mark's name.
#[test]
fn mark_names_are_unique_across_threads() {
    let f = Fixture::new("mark-threads");
    let root = f.path("r");
    fs::create_dir(&root).expect("mkdir");
    let names: BTreeSet<String> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    (0..50)
                        .map(|_| {
                            assert!(seen_as_itself(mark(&root, &root)));
                            mark_name()
                        })
                        .collect::<Vec<String>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("a thread"))
            .collect()
    });
    assert_eq!(names.len(), 400);
    let prefix = format!("stack-mark-{}-", std::process::id());
    assert!(names.iter().all(|n| n.starts_with(&prefix)), "{names:?}");
    assert_eq!(fs::read_dir(&root).expect("read_dir").count(), 0);
}

// --- Backing types by /proc/filesystems (#198, ADR-067) ------------------

/// The check of [`OVL_ROOT`] on an overlay whose upper directory is on a
/// file system of type `kind`, with no sysfs, so no `fc_info` is read.
fn upper_on(f: &Fixture, kind: &[u8], host: HostOverrides) -> Result<Option<Overridden>, HostGap> {
    f.on_overlay(
        OVL_OPTS,
        Some(std::str::from_utf8(kind).expect("UTF-8")),
        None,
    );
    let _ = fs::remove_dir_all(f.path("sys"));
    reset_probe(None, None, false);
    f.stack_check(OVL_ROOT, host, FAST_COMMIT_PROBES)
}

/// A backing directory passes on its own type only where the kernel
/// lists that type without `nodev` (`FS_REQUIRES_DEV`), `fuseblk`
/// excepted: every other type refuses as "cannot be told" with its own
/// reason, and the override lets each through, reported.
#[test]
fn backing_type_rule_by_filesystems_list() {
    for kind in ["xfs", "btrfs", "f2fs", "vfat", "udf", "squashfs", "zonefs"] {
        let f = Fixture::new("bt-pass");
        assert_eq!(
            upper_on(&f, kind.as_bytes(), HostOverrides::default()),
            Ok(None),
            "{kind}"
        );
        assert_eq!(probe_calls(), 0, "{kind}");
        // ecryptfs's lower directory by the same rule.
        let f = Fixture::new("bt-pass");
        f.on_ecryptfs(LOWER, Some(kind), None);
        assert_eq!(
            f.stack_check(ECR_ROOT, HostOverrides::default(), 0),
            Ok(None),
            "{kind}"
        );
    }
    let nodev = "/proc/filesystems lists it as nodev";
    let unlisted = "/proc/filesystems does not list it";
    let subtype = "a FUSE subtype";
    let cases: [(&[u8], &str); 17] = [
        (b"nfs", nodev),
        (b"nfs4", nodev),
        (b"9p", nodev),
        (b"virtiofs", nodev),
        (b"overlay", nodev),
        (b"ecryptfs", nodev),
        (b"aufs", nodev),
        (b"shiftfs", nodev),
        (b"zfs", nodev),
        (b"ubifs", nodev),
        (b"pvfs2", nodev),
        (b"zonefsx", unlisted),
        ("\u{435}xt4".as_bytes(), unlisted),
        (b"fuseblk", "served by a user-space daemon"),
        (b"fuse.sshfs", subtype),
        (b"fuseblk.ntfs-3g", subtype),
        (b"xfs.x", subtype),
    ];
    for (kind, reason) in cases {
        let shown = kind.escape_ascii().to_string();
        let f = Fixture::new("bt-refuse");
        let text = ext4_gap_text(upper_on(&f, kind, HostOverrides::default()));
        assert!(
            text.contains("cannot be told")
                && text.contains(&format!("whose upper directory {UPPER} is on {shown},"))
                && text.contains(reason)
                && text.contains("ADR-067"),
            "{shown}: {text}"
        );
        // Each reason is its own: no row carries another row's reason.
        for other in [nodev, unlisted, subtype, "served by a user-space daemon"] {
            assert_eq!(text.contains(other), other == reason, "{shown}: {text}");
        }
        let said = overridden_text(upper_on(&f, kind, fast_commit_override()));
        assert!(
            said.contains("cannot be told") && said.contains(reason),
            "{shown}: {said}"
        );
        let f = Fixture::new("bt-refuse");
        f.on_ecryptfs(LOWER, Some(std::str::from_utf8(kind).expect("UTF-8")), None);
        let text = ext4_gap_text(f.stack_check(ECR_ROOT, HostOverrides::default(), 0));
        assert!(
            text.contains(&format!("whose lower directory {LOWER} is on")) && text.contains(reason),
            "{shown}: {text}"
        );
    }
}

/// tmpfs, ramfs and rootfs keep their files in memory and nowhere else:
/// they pass without a read of `/proc/filesystems`. hugetlbfs and
/// devtmpfs are not on that list and refuse by it.
#[test]
fn backing_type_memory_list() {
    for kind in ["tmpfs", "ramfs", "rootfs"] {
        let f = Fixture::new("bt-mem");
        fs::remove_file(f.path("proc/filesystems")).expect("rm");
        assert_eq!(
            upper_on(&f, kind.as_bytes(), HostOverrides::default()),
            Ok(None),
            "{kind}"
        );
    }
    for kind in ["hugetlbfs", "devtmpfs"] {
        let f = Fixture::new("bt-mem");
        let text = ext4_gap_text(upper_on(&f, kind.as_bytes(), HostOverrides::default()));
        assert!(text.contains("lists it as nodev"), "{kind}: {text}");
        // Without the list it cannot be told either.
        fs::remove_file(f.path("proc/filesystems")).expect("rm");
        let text = ext4_gap_text(upper_on(&f, kind.as_bytes(), HostOverrides::default()));
        assert!(text.contains("cannot be read"), "{kind}: {text}");
    }
}

/// A `/proc/filesystems` that cannot be read or does not parse refuses a
/// type it would list as a block type, and never passes one.
#[test]
fn filesystems_list_malformed_refuses() {
    let cases: [(&str, Option<&[u8]>, &str); 10] = [
        ("missing", None, "cannot be read"),
        ("empty", Some(b""), "lists no file system"),
        ("no tab", Some(b"\txfs\nnodev overlay\n"), "line 2"),
        ("two tabs", Some(b"\txfs\nnodev\t\toverlay\n"), "line 2"),
        ("an empty name", Some(b"\txfs\nnodev\t\n"), "line 2"),
        ("an unknown first field", Some(b"dev\txfs\n"), "line 1"),
        ("a non-UTF-8 name", Some(b"\txfs\n\tx\xfffs\n"), "line 2"),
        (
            "a conflicting duplicate",
            Some(b"\txfs\nnodev\txfs\n"),
            "xfs twice",
        ),
        ("no final newline", Some(b"\txfs"), "does not end"),
        ("an empty line", Some(b"\txfs\n\n\tbtrfs\n"), "line 2"),
    ];
    for (what, list, reason) in cases {
        let f = Fixture::new("bt-bad");
        match list {
            Some(text) => f.write("proc/filesystems", text),
            None => fs::remove_file(f.path("proc/filesystems")).expect("rm"),
        }
        let text = ext4_gap_text(upper_on(&f, b"xfs", HostOverrides::default()));
        assert!(
            text.contains("cannot be told")
                && text.contains("/proc/filesystems")
                && text.contains(reason),
            "{what}: {text}"
        );
        let said = overridden_text(upper_on(&f, b"xfs", fast_commit_override()));
        assert!(said.contains(reason), "{what}: {said}");
    }
    // A duplicate that agrees is one entry.
    let f = Fixture::new("bt-dup");
    f.write("proc/filesystems", "\txfs\n\txfs\nnodev\ttmpfs\n");
    assert_eq!(upper_on(&f, b"xfs", HostOverrides::default()), Ok(None));
}

/// ext2, ext3 and ext4 go to the counters of D2 as before and never to
/// `/proc/filesystems`: with the list gone, fast commits still refuse and
/// none still pass after the probes.
#[test]
fn ext_types_never_read_filesystems() {
    for kind in ["ext2", "ext3", "ext4"] {
        let f = Fixture::new("bt-ext");
        f.on_overlay(OVL_OPTS, Some(kind), Some((1, 0)));
        fs::remove_file(f.path("proc/filesystems")).expect("rm");
        reset_probe(None, None, false);
        let text = ext4_gap_text(f.stack_check(OVL_ROOT, HostOverrides::default(), 0));
        assert!(
            text.contains(&format!("is on {kind} with fast commits")),
            "{kind}: {text}"
        );
        let f = Fixture::new("bt-ext");
        f.on_overlay(OVL_OPTS, Some(kind), Some((0, 0)));
        fs::remove_file(f.path("proc/filesystems")).expect("rm");
        reset_probe(None, None, false);
        assert_eq!(
            f.stack_check(OVL_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES),
            Ok(None),
            "{kind}"
        );
        assert_eq!(probe_calls(), FAST_COMMIT_PROBES, "{kind}");
    }
}

// --- A backing directory without a mountinfo line (#198, ADR-067 D2) -----

/// A backing directory whose device has no mountinfo line (a btrfs
/// subvolume) is judged by the deepest mount that holds its resolved path,
/// component by component: btrfs passes; FUSE, nfs, an unlisted type,
/// ext4, no covering line, covering lines that disagree, a path that
/// cannot be resolved and a line that does not parse refuse.
#[test]
fn backing_without_mountinfo_line_uses_covering_mount() {
    type Setup = fn(&Fixture);
    // (what, setup, the reason; none: passes)
    let cases: Vec<(&str, Setup, Option<&str>)> = vec![
        ("btrfs", |f| cover(f, "/bf-fixture/disk", "btrfs"), None),
        ("btrfs at /", |f| cover(f, "/", "btrfs"), None),
        (
            "fuse.sshfs",
            |f| cover(f, "/bf-fixture/disk", "fuse.sshfs"),
            Some("a FUSE subtype"),
        ),
        (
            "nfs",
            |f| cover(f, "/bf-fixture/disk", "nfs"),
            Some("lists it as nodev"),
        ),
        (
            "an unlisted type",
            |f| cover(f, "/bf-fixture/disk", "zonefsx"),
            Some("does not list it"),
        ),
        (
            "ext4",
            |f| cover(f, "/bf-fixture/disk", "ext4"),
            Some("the mount that holds it is ext4, which names its own device there"),
        ),
        (
            "no covering line",
            |_| {},
            Some("no line has a mount point that holds /bf-fixture/disk/upper/pods/root"),
        ),
        (
            "two types at the covering mount point",
            |f| {
                cover(f, "/bf-fixture/disk", "btrfs");
                cover(f, "/bf-fixture/disk", "nfs");
            },
            Some("name the types btrfs and nfs"),
        ),
        (
            "a deeper nfs below btrfs",
            |f| {
                cover(f, "/bf-fixture", "btrfs");
                cover(f, "/bf-fixture/disk", "nfs");
            },
            Some("lists it as nodev"),
        ),
        (
            "a deeper nfs listed first",
            |f| {
                cover(f, "/bf-fixture/disk", "nfs");
                cover(f, "/bf-fixture", "btrfs");
            },
            Some("lists it as nodev"),
        ),
        (
            "a deeper btrfs below nfs",
            |f| {
                cover(f, "/bf-fixture", "nfs");
                cover(f, "/bf-fixture/disk", "btrfs");
            },
            None,
        ),
        (
            "a deeper btrfs listed first",
            |f| {
                cover(f, "/bf-fixture/disk", "btrfs");
                cover(f, "/bf-fixture", "nfs");
            },
            None,
        ),
        (
            "/bf-fixture/dis does not hold /bf-fixture/disk",
            |f| {
                cover(f, "/bf-fixture", "btrfs");
                cover(f, "/bf-fixture/dis", "nfs");
            },
            None,
        ),
        (
            "the resolved path, on btrfs",
            |f| {
                set_canonical(UPPER_ROOT, Ok("/bf-fixture/real/pods/root"));
                set_stat("/bf-fixture/real/pods/root", BACK_DEV, 12);
                cover(f, "/bf-fixture/disk", "nfs");
                cover(f, "/bf-fixture/real", "btrfs");
            },
            None,
        ),
        (
            "the resolved path, on nfs",
            |f| {
                set_canonical(UPPER_ROOT, Ok("/bf-fixture/real/pods/root"));
                set_stat("/bf-fixture/real/pods/root", BACK_DEV, 12);
                cover(f, "/bf-fixture/disk", "btrfs");
                cover(f, "/bf-fixture/real", "nfs");
            },
            Some("lists it as nodev"),
        ),
        // A device mounted only in another mount namespace, reached through
        // `/proc/<pid>/root`: the path resolves into this namespace, onto
        // another directory, whose covering mount (btrfs) would pass.
        (
            "a resolved path that is another inode",
            |f| {
                set_canonical(UPPER_ROOT, Ok("/bf-fixture/real/pods/root"));
                set_stat("/bf-fixture/real/pods/root", BACK_DEV, 13);
                cover(f, "/bf-fixture/real", "btrfs");
            },
            Some(
                "its resolved path /bf-fixture/real/pods/root is inode 13 on device 253:9, not \
                 the directory (inode 12 on 253:9): the path leaves this mount namespace",
            ),
        ),
        (
            "a resolved path on another device",
            |f| {
                set_canonical(UPPER_ROOT, Ok("/bf-fixture/real/pods/root"));
                set_stat("/bf-fixture/real/pods/root", (0, 143), 12);
                cover(f, "/bf-fixture/real", "btrfs");
            },
            Some(
                "its resolved path /bf-fixture/real/pods/root is inode 12 on device 0:143, not \
                 the directory (inode 12 on 253:9)",
            ),
        ),
        (
            "a resolved path that cannot be looked at",
            |f| {
                set_canonical(UPPER_ROOT, Ok("/bf-fixture/real/pods/root"));
                fail_stat("/bf-fixture/real/pods/root", ErrorKind::NotFound);
                cover(f, "/bf-fixture/real", "btrfs");
            },
            Some(
                "/bf-fixture/real/pods/root, the resolved path of \
                 /bf-fixture/disk/upper/pods/root, cannot be looked at",
            ),
        ),
        (
            "a path that cannot be resolved",
            |f| {
                set_canonical(UPPER_ROOT, Err(ErrorKind::NotFound));
                cover(f, "/bf-fixture/disk", "btrfs");
            },
            Some("/bf-fixture/disk/upper/pods/root cannot be resolved"),
        ),
        (
            "a line cut short elsewhere",
            |f| {
                cover(f, "/bf-fixture/disk", "btrfs");
                append_line(f, "91 1 4093:7 / /z rw");
            },
            Some("a mountinfo line of device 4093:7 has no type"),
        ),
    ];
    for (what, setup, reason) in cases {
        let f = Fixture::new("st-cover");
        CANONICAL.with(|c| c.borrow_mut().clear());
        f.on_overlay(OVL_OPTS, None, None);
        setup(&f);
        reset_probe(None, None, false);
        let found = f.stack_check(OVL_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES);
        match reason {
            None => assert_eq!(found, Ok(None), "{what}"),
            Some(reason) => {
                let text = ext4_gap_text(found);
                assert!(
                    text.contains("cannot be told")
                        && text.contains(&format!("whose upper directory {UPPER}"))
                        && text.contains(reason),
                    "{what}: {text}"
                );
                let said = overridden_text(f.stack_check(
                    OVL_ROOT,
                    fast_commit_override(),
                    FAST_COMMIT_PROBES,
                ));
                assert!(said.contains(reason), "{what}: {said}");
            }
        }
        assert_eq!(probe_calls(), 0, "{what}");
    }
    CANONICAL.with(|c| c.borrow_mut().clear());
    // An ecryptfs lower directory by the same rule.
    for (kind, passes) in [("btrfs", true), ("nfs", false)] {
        let f = Fixture::new("st-cover-ecr");
        f.on_ecryptfs(LOWER, None, None);
        cover(&f, "/bf-fixture/disk", kind);
        let found = f.stack_check(ECR_ROOT, HostOverrides::default(), 0);
        if passes {
            assert_eq!(found, Ok(None), "{kind}");
        } else {
            let text = ext4_gap_text(found);
            assert!(text.contains("lists it as nodev"), "{kind}: {text}");
        }
    }
    // And a source that resolves onto another directory refuses.
    let f = Fixture::new("st-cover-ecr-ns");
    f.on_ecryptfs(LOWER, None, None);
    set_canonical(LOWER, Ok("/bf-fixture/real/.private"));
    set_stat("/bf-fixture/real/.private", BACK_DEV, 4243);
    cover(&f, "/bf-fixture/real", "btrfs");
    let text = ext4_gap_text(f.stack_check(ECR_ROOT, HostOverrides::default(), 0));
    assert!(
        text.contains("is inode 4243 on device 253:9, not the directory (inode 4242 on 253:9)"),
        "{text}"
    );
    CANONICAL.with(|c| c.borrow_mut().clear());
}

// --- The overlay mark by inode number (#198, ADR-067 D3) ----------------

/// A decoy of the mark's predictable name in a replaced upper directory on
/// a type that passes is seen by name; its inode number is not the mark's,
/// so the root refuses, also above ext4 and before its counters are read.
/// The override lets it through, reported.
#[test]
fn stacked_overlay_mirror_renumbering_inodes_refuses() {
    for (kind, counters) in [("xfs", None), ("ext4", Some((0, 0)))] {
        let f = Fixture::new("st-decoy");
        f.on_overlay(OVL_OPTS, Some(kind), counters);
        set_mark_backing_ino(99);
        reset_probe(None, None, false);
        let text =
            ext4_gap_text(f.stack_check(OVL_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES));
        assert!(
            text.contains("cannot be told")
                && text.contains(&format!(
                    "a file made in the root has inode {MARK_INO} there, and the file of its name \
                     in {UPPER_ROOT} has inode 99, so that is another file and {UPPER} is not \
                     this overlay's upper directory now"
                )),
            "{kind}: {text}"
        );
        assert_eq!(probe_calls(), 0, "{kind}");
        assert_eq!(mark_calls().len(), 1, "{kind}");
        let said = overridden_text(f.stack_check(OVL_ROOT, fast_commit_override(), 0));
        assert!(said.contains("has inode 99"), "{kind}: {said}");
    }
}

/// The mark seen with the root's inode number passes, as before.
#[test]
fn stacked_overlay_matching_inode_passes() {
    let f = Fixture::new("st-same-ino");
    f.on_overlay(OVL_OPTS, Some("xfs"), None);
    set_mark_backing_ino(MARK_INO);
    reset_probe(None, None, false);
    assert_eq!(
        f.stack_check(OVL_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES),
        Ok(None)
    );
    let f = Fixture::new("st-same-ino");
    f.on_overlay(OVL_OPTS, Some("ext4"), Some((0, 0)));
    set_mark_backing_ino(MARK_INO);
    reset_probe(None, None, false);
    assert_eq!(
        f.stack_check(OVL_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES),
        Ok(None)
    );
    assert_eq!(probe_calls(), FAST_COMMIT_PROBES);
}

/// The real mark reports both inode numbers: equal where the directory is
/// the root's own; the decoy's where a file of the name was made before;
/// a directory or a symlink under the name is no file. The root is empty
/// afterwards.
#[test]
fn mark_reports_both_inodes() {
    let f = Fixture::new("mark-ino");
    let root = f.path("r");
    let other = f.path("o");
    fs::create_dir(&root).expect("mkdir");
    fs::create_dir(&other).expect("mkdir");
    match mark_in(&root, &root, "m1").expect("mark") {
        MarkSeen::Seen {
            root_ino,
            backing_ino,
        } => assert_eq!(root_ino, backing_ino),
        MarkSeen::Absent => panic!("not seen in its own directory"),
    }
    fs::write(other.join("m2"), "").expect("decoy");
    let decoy = fs::metadata(other.join("m2")).expect("stat").ino();
    match mark_in(&root, &other, "m2").expect("mark") {
        MarkSeen::Seen {
            root_ino,
            backing_ino,
        } => {
            assert_eq!(backing_ino, decoy);
            assert_ne!(root_ino, backing_ino);
        }
        MarkSeen::Absent => panic!("the decoy is a regular file"),
    }
    fs::create_dir(other.join("m3")).expect("mkdir");
    assert_eq!(
        mark_in(&root, &other, "m3").expect("mark"),
        MarkSeen::Absent
    );
    symlink(other.join("m2"), other.join("m4")).expect("symlink");
    assert_eq!(
        mark_in(&root, &other, "m4").expect("mark"),
        MarkSeen::Absent
    );
    assert_eq!(fs::read_dir(&root).expect("read_dir").count(), 0);
}

// --- The ecryptfs proof inside the root (#198, ADR-067 D4) --------------

/// The super options of the fixtures' ecryptfs mounts.
const ECR_OPTS: &str = "rw,ecryptfs_sig=0123456789abcdef,ecryptfs_cipher=aes,ecryptfs_key_bytes=16";

/// The refusal of [`ECR_ROOT`] on ecryptfs over xfs when the proof answers
/// `verdict`, after checking that the override lets it through.
fn ecryptfs_refusal(verdict: Result<LowerVerdict, ErrorKind>) -> String {
    let f = Fixture::new("st-ecr-proof");
    f.on_ecryptfs(LOWER, Some("xfs"), None);
    reset_lower(verdict);
    reset_probe(None, None, false);
    let text = ext4_gap_text(f.stack_check(ECR_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES));
    assert_eq!(probe_calls(), 0, "{text}");
    assert_eq!(lower_calls().len(), 1, "{text}");
    let said = overridden_text(f.stack_check(ECR_ROOT, fast_commit_override(), 0));
    assert!(said.contains("cannot be told"), "{said}");
    assert!(
        text.contains("cannot be told")
            && text.contains(&format!("the adapter root {ECR_ROOT} "))
            && text.contains(&format!("is on ecryptfs, whose lower directory {LOWER}: ")),
        "{text}"
    );
    text
}

/// A clone with the source's file system id and root inode over its path:
/// the file made in the root does not appear there, and the root refuses,
/// also above ext4 before its counters are read.
#[test]
fn stacked_ecryptfs_clone_with_same_id_refuses() {
    let dir = PathBuf::from(LOWER).join("p");
    let text = ecryptfs_refusal(Ok(LowerVerdict::Missing { dir: dir.clone() }));
    assert!(
        text.contains(&format!(
            "a file made in the root did not appear in {}",
            dir.display()
        )) && text.contains("such as a clone"),
        "{text}"
    );
    let f = Fixture::new("st-ecr-clone");
    f.on_ecryptfs(LOWER, Some("ext4"), Some((0, 0)));
    reset_lower(Ok(LowerVerdict::Missing { dir }));
    reset_probe(None, None, false);
    let text = ext4_gap_text(f.stack_check(ECR_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES));
    assert!(text.contains("did not appear"), "{text}");
    assert_eq!(probe_calls(), 0);
}

/// A clone that holds an entry with the mark's inode number, which the
/// removal of the mark does not remove, refuses.
#[test]
fn stacked_ecryptfs_static_entry_refuses() {
    let path = PathBuf::from(LOWER).join("ECRYPTFS_FNEK_x");
    let text = ecryptfs_refusal(Ok(LowerVerdict::StillThere { path: path.clone() }));
    assert!(
        text.contains(&format!(
            "{}, which has the inode of a file made in the root, is still there after that file \
             was removed",
            path.display()
        )),
        "{text}"
    );
}

/// A proved lower directory passes: one proof per check with the root,
/// the mount point, the root's path below it, the source, the root's
/// device and inode number and the budget.
#[test]
fn stacked_ecryptfs_proved_passes() {
    let f = Fixture::new("st-ecr-proved");
    f.on_ecryptfs(LOWER, Some("xfs"), None);
    reset_probe(None, None, false);
    assert_eq!(
        f.stack_check(ECR_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES),
        Ok(None)
    );
    assert_eq!(
        lower_calls(),
        vec![LowerProof {
            root: PathBuf::from(ECR_ROOT),
            point: PathBuf::from(ECR_POINT),
            components: vec![OsString::from("pods"), OsString::from("root")],
            source: PathBuf::from(LOWER),
            source_dev: makedev(BACK_DEV),
            root_id: (makedev(STACK_DEV), 21),
            budget: LOWER_SCAN_LIMIT,
        }]
    );
    assert_eq!(LOWER_SCAN_LIMIT, 1_048_576);
    // The root is the mount point: no component.
    set_stat(ECR_POINT, STACK_DEV, 4242);
    reset_lower(Ok(LowerVerdict::Proved));
    assert_eq!(
        f.stack_check(ECR_POINT, HostOverrides::default(), 0),
        Ok(None)
    );
    let calls = lower_calls();
    assert_eq!(calls.len(), 1);
    assert!(calls[0].components.is_empty(), "{calls:?}");
    assert_eq!(calls[0].root, Path::new(ECR_POINT));
}

/// A root reached through a bind of a subtree of the ecryptfs mount
/// (mount root `/sub` at `/bf-fixture/bind`) is walked from the mount
/// point of the line with the mount root `/`, `sub` first.
#[test]
fn stacked_ecryptfs_bind_of_subtree_walks_mount_root() {
    let f = Fixture::new("st-ecr-bind");
    f.on_ecryptfs(LOWER, Some("xfs"), None);
    let (major, minor) = STACK_DEV;
    append_line(
        &f,
        format!("73 1 {major}:{minor} /sub /bf-fixture/bind rw - ecryptfs {LOWER} {ECR_OPTS}"),
    );
    let root = "/bf-fixture/bind/pods/root";
    set_stat(root, STACK_DEV, 31);
    assert_eq!(f.stack_check(root, HostOverrides::default(), 0), Ok(None));
    let calls = lower_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].point, Path::new(ECR_POINT));
    assert_eq!(calls[0].root, Path::new(root));
    assert_eq!(
        calls[0].components,
        vec![
            OsString::from("sub"),
            OsString::from("pods"),
            OsString::from("root")
        ]
    );
    assert_eq!(calls[0].root_id, (makedev(STACK_DEV), 31));
}

/// At `create` (no probe) an ecryptfs root is proved once per check, with
/// no probe; at `new` once, then the probes.
#[test]
fn stacked_ecryptfs_create_marks_without_probe() {
    let f = Fixture::new("st-ecr-create");
    f.on_ecryptfs(LOWER, Some("ext4"), Some((0, 0)));
    reset_probe(None, None, false);
    for _ in 0..2 {
        assert_eq!(
            f.stack_check(ECR_ROOT, HostOverrides::default(), 0),
            Ok(None)
        );
    }
    assert_eq!(probe_calls(), 0);
    assert_eq!(lower_calls().len(), 2, "one proof per check");
    reset_lower(Ok(LowerVerdict::Proved));
    assert_eq!(
        f.stack_check(ECR_ROOT, HostOverrides::default(), FAST_COMMIT_PROBES),
        Ok(None)
    );
    assert_eq!(probe_calls(), FAST_COMMIT_PROBES);
    assert_eq!(lower_calls().len(), 1);
    // A refusing proof at `create` refuses that `create`.
    reset_lower(Ok(LowerVerdict::Missing {
        dir: PathBuf::from(LOWER),
    }));
    ext4_gap_text(f.stack_check(ECR_ROOT, HostOverrides::default(), 0));
}

/// Every verdict that is not a proof refuses with its own reason.
#[test]
fn stacked_ecryptfs_refusal_reasons() {
    let lower = PathBuf::from(LOWER);
    let rows: Vec<(Result<LowerVerdict, ErrorKind>, String)> = vec![
        (
            Ok(LowerVerdict::NotDirectory {
                path: PathBuf::from(ECR_POINT).join("pods"),
                what: String::from("a symbolic link"),
            }),
            format!("reaches {ECR_POINT}/pods as a symbolic link, not a directory of this mount"),
        ),
        (
            Ok(LowerVerdict::WrongPath {
                path: PathBuf::from(ECR_ROOT),
            }),
            format!(
                "the root's path through the mount point {ECR_POINT}, {ECR_ROOT}, is not the adapter root now"
            ),
        ),
        (
            Ok(LowerVerdict::NoLevel {
                dir: lower.clone(),
                ino: 5,
                unconfirmed: false,
            }),
            format!("a directory with inode 5, and in {LOWER} no entry carries it"),
        ),
        (
            Ok(LowerVerdict::NoLevel {
                dir: lower.clone(),
                ino: 5,
                unconfirmed: true,
            }),
            format!("in {LOWER} only entries that are not a directory with that inode carry it"),
        ),
        (
            Ok(LowerVerdict::Unlistable {
                path: lower.clone(),
                error: String::from("Permission denied (os error 13)"),
            }),
            format!("{LOWER} cannot be listed: Permission denied (os error 13)"),
        ),
        (
            Ok(LowerVerdict::Missing { dir: lower.clone() }),
            format!("a file made in the root did not appear in {LOWER}"),
        ),
        (
            Ok(LowerVerdict::StillThere {
                path: lower.join("x"),
            }),
            format!("{LOWER}/x, which has the inode of a file made in the root, is still there"),
        ),
        (
            Ok(LowerVerdict::TooMany {
                limit: LOWER_SCAN_LIMIT,
            }),
            String::from("takes more than 1048576 directory entries, the limit of one check"),
        ),
        (
            Ok(LowerVerdict::OtherDevice {
                path: lower.join("x"),
                dev: makedev((8, 3)),
            }),
            format!(
                "{LOWER}/x, where the root's lower files are, is on device 8:3 and the source on \
                 253:9, so another mount stands in the lower tree"
            ),
        ),
        (
            Err(ErrorKind::StorageFull),
            String::from("a file made in the root to find in it failed"),
        ),
    ];
    let reasons: Vec<String> = rows.iter().map(|(_, r)| r.clone()).collect();
    for (verdict, reason) in rows {
        let text = ecryptfs_refusal(verdict.clone());
        assert!(text.contains(&reason), "{verdict:?}: {text}");
        assert!(text.contains("ADR-067"), "{verdict:?}: {text}");
        for other in &reasons {
            assert_eq!(
                text.contains(other.as_str()),
                *other == reason,
                "{verdict:?}: {text}"
            );
        }
    }
}

/// The proof is asked to make its file in the adapter root, never in the
/// mount point or another directory above the root; and the overlay mark
/// is not used for ecryptfs.
#[test]
fn stacked_ecryptfs_writes_only_inside_root() {
    let f = Fixture::new("st-ecr-inside");
    f.on_ecryptfs(LOWER, Some("xfs"), None);
    assert_eq!(
        f.stack_check(ECR_ROOT, HostOverrides::default(), 0),
        Ok(None)
    );
    let calls = lower_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].root, Path::new(ECR_ROOT));
    assert_ne!(calls[0].root, calls[0].point);
    assert_eq!(mark_calls(), vec![]);
}

/// A file system view for the lower proof: real directories, with entries
/// padded, hidden, replaced or unlistable, nodes replaced, and a hard link
/// to the root's mark made in a directory before it is listed.
#[derive(Default)]
struct FakeFs {
    /// Entries listed before the real ones, which match nothing.
    pad: BTreeMap<PathBuf, usize>,
    /// Directories whose real entries are not listed.
    hide: BTreeSet<PathBuf>,
    /// Directories whose listing fails.
    unlistable: BTreeSet<PathBuf>,
    /// Entries listed instead of the real ones.
    listed: BTreeMap<PathBuf, Vec<(OsString, u64)>>,
    /// `lstat` answers instead of the real ones.
    nodes: BTreeMap<PathBuf, Node>,
    /// (the root, a directory, a name): before the directory is listed, a
    /// hard link to the root's mark is made in it under the name.
    link_mark: Option<(PathBuf, PathBuf, OsString)>,
    /// Directories whose entries `lstat` shows on another device.
    moved: BTreeSet<PathBuf>,
}

impl LowerFs for FakeFs {
    fn entries(&self, dir: &Path) -> io::Result<Entries> {
        if self.unlistable.contains(dir) {
            return Err(io::Error::from(ErrorKind::PermissionDenied));
        }
        if let Some((root, at, name)) = &self.link_mark
            && at == dir
        {
            let mark = fs::read_dir(root)?
                .filter_map(Result::ok)
                .find(|e| e.file_name().as_bytes().starts_with(b"stack-mark-"))
                .expect("a mark in the root");
            fs::hard_link(mark.path(), dir.join(name))?;
        }
        let pad = self.pad.get(dir).copied().unwrap_or(0) as u64;
        let padding = (0..pad).map(|i| Ok((OsString::from(format!("pad-{i}")), u64::MAX - i)));
        let real: Entries = if let Some(list) = self.listed.get(dir) {
            Box::new(list.clone().into_iter().map(Ok))
        } else if self.hide.contains(dir) {
            Box::new(std::iter::empty())
        } else {
            HostFs.entries(dir)?
        };
        Ok(Box::new(padding.chain(real)))
    }

    fn lstat(&self, path: &Path) -> io::Result<Node> {
        match self.nodes.get(path) {
            Some(node) => Ok(*node),
            None if path.parent().is_some_and(|p| self.moved.contains(p)) => {
                HostFs.lstat(path).map(|node| Node {
                    dev: node.dev ^ 0xffff,
                    ..node
                })
            }
            None => HostFs.lstat(path),
        }
    }
}

/// A proof of the real directory `point`/`parts` with `source` as the
/// lower directory of `point`.
fn real_proof(point: &Path, parts: &[&[u8]], source: &Path) -> LowerProof {
    let mut root = point.to_path_buf();
    for part in parts {
        root.push(OsStr::from_bytes(part));
    }
    let meta = fs::metadata(&root).expect("stat the root");
    LowerProof {
        root,
        point: point.to_path_buf(),
        components: parts
            .iter()
            .map(|p| OsStr::from_bytes(p).to_os_string())
            .collect(),
        source: source.to_path_buf(),
        source_dev: fs::metadata(source).expect("stat the source").dev(),
        root_id: (meta.dev(), meta.ino()),
        budget: LOWER_SCAN_LIMIT,
    }
}

/// The inode number of a path.
fn ino(path: impl AsRef<Path>) -> u64 {
    fs::symlink_metadata(path).expect("lstat").ino()
}

/// No mark file is left anywhere below `dir`.
fn assert_no_mark(dir: &Path) {
    for entry in fs::read_dir(dir).expect("read_dir") {
        let entry = entry.expect("entry");
        assert!(
            !entry.file_name().as_bytes().starts_with(b"stack-mark-"),
            "{} left",
            entry.path().display()
        );
        if entry.file_type().expect("type").is_dir() {
            assert_no_mark(&entry.path());
        }
    }
}

/// A plain tree used as both the mount and its lower directory: every
/// level is found by inode number and the mark appears, for a root at the
/// mount point (no level) and one to three levels below.
#[test]
fn lower_walk_finds_each_level() {
    let f = Fixture::new("lower-walk");
    let t = f.path("t");
    fs::create_dir_all(t.join("a/b/c")).expect("mkdir");
    fs::write(t.join("a/file"), "").expect("write");
    let rows: [&[&[u8]]; 4] = [&[], &[b"a"], &[b"a", b"b"], &[b"a", b"b", b"c"]];
    for parts in rows {
        let proof = real_proof(&t, parts, &t);
        assert_eq!(verdict(&HostFs, &proof), LowerVerdict::Proved, "{parts:?}");
    }
    assert_no_mark(&t);
}

/// The verdict of a proof that ran.
fn verdict(fs: &dyn LowerFs, proof: &LowerProof) -> LowerVerdict {
    prove_lower(fs, proof).expect("the proof ran")
}

/// A copy of the tree as the lower directory (same names, other inode
/// numbers): the first level is not found, and a root at the mount point
/// finds no mark in the copy.
#[test]
fn lower_walk_clone_has_other_inodes() {
    let f = Fixture::new("lower-clone");
    let t = f.path("t");
    let c = f.path("c");
    fs::create_dir_all(t.join("a/b")).expect("mkdir");
    fs::create_dir_all(c.join("a/b")).expect("mkdir");
    assert_eq!(
        verdict(&HostFs, &real_proof(&t, &[b"a", b"b"], &c)),
        LowerVerdict::NoLevel {
            dir: c.clone(),
            ino: ino(t.join("a")),
            unconfirmed: false,
        }
    );
    assert_eq!(
        verdict(&HostFs, &real_proof(&t, &[], &c)),
        LowerVerdict::Missing { dir: c.clone() }
    );
    assert_no_mark(&t);
    assert_no_mark(&c);
}

/// An entry with the level's inode number that is not a directory with it
/// (a file, or a directory whose `lstat` gives another number) is skipped:
/// no level, said as "only entries that are not ... carry it". A directory
/// with it after such an entry is found.
#[test]
fn lower_walk_non_directory_match() {
    let f = Fixture::new("lower-nondir");
    let t = f.path("t");
    let s = f.path("s");
    fs::create_dir_all(t.join("a")).expect("mkdir");
    fs::create_dir_all(s.join("d")).expect("mkdir");
    fs::write(s.join("f"), "").expect("write");
    let n = ino(t.join("a"));
    let proof = real_proof(&t, &[b"a"], &s);
    let mut fake = FakeFs::default();
    fake.listed
        .insert(s.clone(), vec![(OsString::from("f"), n)]);
    fake.nodes.insert(
        s.join("f"),
        Node {
            dev: 0,
            ino: n,
            kind: NodeKind::File,
        },
    );
    let unconfirmed = LowerVerdict::NoLevel {
        dir: s.clone(),
        ino: n,
        unconfirmed: true,
    };
    assert_eq!(verdict(&fake, &proof), unconfirmed);
    // A directory whose `lstat` gives another number.
    fake.listed
        .insert(s.clone(), vec![(OsString::from("d"), n)]);
    assert_eq!(verdict(&fake, &proof), unconfirmed);
    // The file first, then the directory with the number: found.
    fake.listed.insert(
        s.clone(),
        vec![(OsString::from("f"), n), (OsString::from("d"), n)],
    );
    fake.nodes.insert(
        s.join("d"),
        Node {
            dev: proof.source_dev,
            ino: n,
            kind: NodeKind::Directory,
        },
    );
    // The mark is looked for in `s/d`, which does not show it.
    assert_eq!(
        verdict(&fake, &proof),
        LowerVerdict::Missing { dir: s.join("d") }
    );
    assert_no_mark(&t);
}

/// A level found on another device than the source refuses: a clone with
/// the source's file system id over the source path, with the real lower
/// directory bound inside it, shows the hidden directory's `d_ino` and,
/// through the bind, a directory with that number on the real lower file
/// system (review of #198). The bind stands in as a symbolic link whose
/// `lstat` is the real directory's on another device.
#[test]
fn lower_walk_level_on_another_device_refuses() {
    let f = Fixture::new("lower-level-dev");
    let t = f.path("t");
    let c = f.path("c");
    fs::create_dir_all(t.join("a")).expect("mkdir");
    fs::create_dir_all(&c).expect("mkdir");
    std::os::unix::fs::symlink(t.join("a"), c.join("enc-a")).expect("symlink");
    let real = HostFs.lstat(&t.join("a")).expect("lstat");
    let proof = real_proof(&t, &[b"a"], &c);
    let mut fake = FakeFs::default();
    fake.listed
        .insert(c.clone(), vec![(OsString::from("enc-a"), real.ino)]);
    let moved = Node {
        dev: real.dev ^ 0xffff,
        ..real
    };
    fake.nodes.insert(c.join("enc-a"), moved);
    assert_eq!(
        verdict(&fake, &proof),
        LowerVerdict::OtherDevice {
            path: c.join("enc-a"),
            dev: moved.dev,
        }
    );
    assert_no_mark(&t);
    // The same level on the source's device is followed.
    fake.nodes.insert(c.join("enc-a"), real);
    assert_eq!(verdict(&fake, &proof), LowerVerdict::Proved);
    assert_no_mark(&t);
}

/// The lower file of the file made in the root on another device than the
/// source refuses, though every level is on it; the file is removed.
#[test]
fn lower_mark_on_another_device_refuses() {
    let f = Fixture::new("lower-mark-dev");
    let t = f.path("t");
    let s = f.path("s");
    fs::create_dir_all(t.join("a")).expect("mkdir");
    fs::create_dir_all(&s).expect("mkdir");
    std::os::unix::fs::symlink(t.join("a"), s.join("d")).expect("symlink");
    let real = HostFs.lstat(&t.join("a")).expect("lstat");
    let proof = real_proof(&t, &[b"a"], &s);
    let mut fake = FakeFs::default();
    fake.listed
        .insert(s.clone(), vec![(OsString::from("d"), real.ino)]);
    fake.nodes.insert(s.join("d"), real);
    fake.moved.insert(s.join("d"));
    match verdict(&fake, &proof) {
        LowerVerdict::OtherDevice { path, dev } => {
            assert_eq!(path.parent(), Some(s.join("d").as_path()), "{path:?}");
            assert!(
                path.file_name()
                    .is_some_and(|n| n.as_bytes().starts_with(b"stack-mark-")),
                "{path:?}"
            );
            assert_eq!(dev, real.dev ^ 0xffff);
        }
        other => panic!("{other:?}"),
    }
    assert_no_mark(&t);
    fake.moved.clear();
    assert_eq!(verdict(&fake, &proof), LowerVerdict::Proved);
    assert_no_mark(&t);
}

/// A component of the root's path through the mount point that is a
/// symbolic link, a file or another mount refuses, naming it.
#[test]
fn lower_walk_symlink_component_refused() {
    let f = Fixture::new("lower-link");
    let t = f.path("t");
    fs::create_dir_all(t.join("x")).expect("mkdir");
    symlink("x", t.join("a")).expect("symlink");
    fs::write(t.join("file"), "").expect("write");
    // `real_proof` follows the link for the root's id: the kernel's path.
    assert_eq!(
        verdict(&HostFs, &real_proof(&t, &[b"a"], &t)),
        LowerVerdict::NotDirectory {
            path: t.join("a"),
            what: String::from("a symbolic link"),
        }
    );
    let mut proof = real_proof(&t, &[b"x"], &t);
    proof.components = vec![OsString::from("file")];
    assert_eq!(
        verdict(&HostFs, &proof),
        LowerVerdict::NotDirectory {
            path: t.join("file"),
            what: String::from("a regular file"),
        }
    );
    // Another mount: a directory on another device.
    let proof = real_proof(&t, &[b"x"], &t);
    let mut fake = FakeFs::default();
    fake.nodes.insert(
        t.join("x"),
        Node {
            dev: makedev((4091, 3)),
            ino: ino(t.join("x")),
            kind: NodeKind::Directory,
        },
    );
    assert_eq!(
        verdict(&fake, &proof),
        LowerVerdict::NotDirectory {
            path: t.join("x"),
            what: String::from("another mount (device 4091:3)"),
        }
    );
    assert_no_mark(&t);
}

/// The path through the mount point must end at the root's device and
/// inode number, with and without components.
#[test]
fn lower_walk_path_must_reach_the_root() {
    let f = Fixture::new("lower-path");
    let t = f.path("t");
    fs::create_dir_all(t.join("a")).expect("mkdir");
    fs::create_dir_all(t.join("b")).expect("mkdir");
    let mut proof = real_proof(&t, &[b"a"], &t);
    proof.root_id.1 = ino(t.join("b"));
    assert_eq!(
        verdict(&HostFs, &proof),
        LowerVerdict::WrongPath { path: t.join("a") }
    );
    let mut proof = real_proof(&t, &[], &t);
    proof.root_id.0 ^= 1;
    assert_eq!(
        verdict(&HostFs, &proof),
        LowerVerdict::WrongPath { path: t.clone() }
    );
    assert_no_mark(&t);
}

/// The lower tree has a level's number one level up or down from where
/// the walk looks: refused at that level.
#[test]
fn lower_walk_wrong_level_is_refused() {
    let f = Fixture::new("lower-level");
    let t = f.path("t");
    fs::create_dir_all(t.join("a/b")).expect("mkdir");
    // The source one level down: `t/a` holds `b`, not `a`.
    assert_eq!(
        verdict(&HostFs, &real_proof(&t, &[b"a", b"b"], &t.join("a"))),
        LowerVerdict::NoLevel {
            dir: t.join("a"),
            ino: ino(t.join("a")),
            unconfirmed: false,
        }
    );
    // The source one level up: the fixture holds `t`, not `a`.
    assert_eq!(
        verdict(&HostFs, &real_proof(&t, &[b"a", b"b"], &f.0)),
        LowerVerdict::NoLevel {
            dir: f.0.clone(),
            ino: ino(t.join("a")),
            unconfirmed: false,
        }
    );
    assert_no_mark(&t);
}

/// Whatever the verdict, the file made in the root is gone afterwards:
/// proved, missing, still there, too many entries, an unlistable lower
/// directory.
#[test]
fn lower_mark_proves_and_cleans() {
    let f = Fixture::new("lower-clean");
    let r = f.path("r");
    let l = f.path("l");
    fs::create_dir_all(&r).expect("mkdir");
    fs::create_dir_all(&l).expect("mkdir");
    assert_eq!(
        verdict(&HostFs, &real_proof(&r, &[], &r)),
        LowerVerdict::Proved
    );
    assert_eq!(fs::read_dir(&r).expect("read_dir").count(), 0);
    assert_eq!(
        verdict(&HostFs, &real_proof(&r, &[], &l)),
        LowerVerdict::Missing { dir: l.clone() }
    );
    assert_eq!(fs::read_dir(&r).expect("read_dir").count(), 0);
    let mut fake = FakeFs::default();
    fake.unlistable.insert(r.clone());
    match verdict(&fake, &real_proof(&r, &[], &r)) {
        LowerVerdict::Unlistable { path, error } => {
            assert_eq!(path, r);
            assert!(error.contains("ermission"), "{error}");
        }
        other => panic!("not unlistable: {other:?}"),
    }
    assert_eq!(fs::read_dir(&r).expect("read_dir").count(), 0);
    let mut proof = real_proof(&r, &[], &r);
    proof.budget = 0;
    assert_eq!(verdict(&HostFs, &proof), LowerVerdict::TooMany { limit: 0 });
    assert_eq!(fs::read_dir(&r).expect("read_dir").count(), 0);
    // A root the mark cannot be made in: an error, nothing left.
    let mut proof = real_proof(&r, &[], &r);
    proof.root = f.path("gone");
    assert!(prove_lower(&HostFs, &proof).is_err());
}

/// A clone that holds a static entry with the mark's inode number (here a
/// hard link made just before the scan): the entry survives the mark's
/// removal and the root refuses; the root is empty afterwards.
#[test]
fn lower_mark_static_entry_is_still_there() {
    let f = Fixture::new("lower-static");
    let r = f.path("r");
    let l = f.path("l");
    fs::create_dir_all(&r).expect("mkdir");
    fs::create_dir_all(&l).expect("mkdir");
    let fake = FakeFs {
        link_mark: Some((r.clone(), l.clone(), OsString::from("static"))),
        ..FakeFs::default()
    };
    assert_eq!(
        verdict(&fake, &real_proof(&r, &[], &l)),
        LowerVerdict::StillThere {
            path: l.join("static"),
        }
    );
    assert_eq!(fs::read_dir(&r).expect("read_dir").count(), 0);
    assert!(fs::symlink_metadata(l.join("static")).is_ok());
}

/// The budget counts every entry examined, across all levels and the mark
/// scan: three levels of 11 entries each pass with a budget of 33 and
/// refuse with 32, though each level alone is under it.
#[test]
fn lower_budget_is_total_across_levels() {
    let f = Fixture::new("lower-total");
    let t = f.path("t");
    fs::create_dir_all(t.join("a/b")).expect("mkdir");
    let mut fake = FakeFs::default();
    for dir in [t.clone(), t.join("a"), t.join("a/b")] {
        fake.pad.insert(dir, 10);
    }
    for (budget, want) in [
        (33, LowerVerdict::Proved),
        (32, LowerVerdict::TooMany { limit: 32 }),
    ] {
        let mut proof = real_proof(&t, &[b"a", b"b"], &t);
        proof.budget = budget;
        assert_eq!(verdict(&fake, &proof), want, "{budget}");
    }
    assert_no_mark(&t);
}

/// The budget's edges: one matching entry with a budget of 1 passes and
/// with 0 refuses; as many entries as the budget without the mark is
/// `Missing`, one more is `TooMany`.
#[test]
fn lower_budget_boundaries() {
    let f = Fixture::new("lower-edges");
    let r = f.path("r");
    fs::create_dir_all(&r).expect("mkdir");
    for (budget, want) in [
        (1, LowerVerdict::Proved),
        (0, LowerVerdict::TooMany { limit: 0 }),
    ] {
        let mut proof = real_proof(&r, &[], &r);
        proof.budget = budget;
        assert_eq!(verdict(&HostFs, &proof), want, "{budget}");
    }
    let mut fake = FakeFs::default();
    fake.hide.insert(r.clone());
    for (pad, want) in [
        (5, LowerVerdict::Missing { dir: r.clone() }),
        (6, LowerVerdict::TooMany { limit: 5 }),
    ] {
        fake.pad.insert(r.clone(), pad);
        let mut proof = real_proof(&r, &[], &r);
        proof.budget = 5;
        assert_eq!(verdict(&fake, &proof), want, "{pad}");
    }
    assert_eq!(fs::read_dir(&r).expect("read_dir").count(), 0);
}

/// Names that are not UTF-8, in the root's path and beside it in the lower
/// directory, are matched by inode number like any other.
#[test]
fn lower_non_utf8_names() {
    let f = Fixture::new("lower-bytes");
    let t = f.path("t");
    let a = t.join(OsStr::from_bytes(b"\xff\xfe"));
    fs::create_dir_all(a.join(OsStr::from_bytes(b"b\x80"))).expect("mkdir");
    fs::create_dir_all(t.join(OsStr::from_bytes(b"\xc3"))).expect("mkdir");
    fs::write(a.join(OsStr::from_bytes(b"\xe2x")), "").expect("write");
    assert_eq!(
        verdict(&HostFs, &real_proof(&t, &[b"\xff\xfe", b"b\x80"], &t)),
        LowerVerdict::Proved
    );
    assert_no_mark(&t);
}

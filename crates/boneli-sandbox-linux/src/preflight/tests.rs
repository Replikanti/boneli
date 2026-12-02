//! The preflight over fixture trees (ADR-042, D9): every rule of the
//! module, group, binfmt and nsdelegate checks, and the overrides.

use super::*;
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

/// A host tree: a procfs with a runner of uid and gid 1000 and no other
/// group, cgroup2 with nsdelegate, modules not disabled, a module tree of
/// [`RELEASE`] that names [`WANTED`], an empty binfmt_misc, and two empty
/// kmod directories (`etc`, `usr`) with a missing one between them.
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
        f.write("proc/sys/kernel/osrelease", &format!("{RELEASE}\n"));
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
        fs::create_dir_all(f.path("etc")).expect("mkdir etc");
        fs::create_dir_all(f.path("usr")).expect("mkdir usr");
        f
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    fn write(&self, rel: &str, content: &str) {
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
            &format!(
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
    f.write("proc/sys/kernel/osrelease", &format!("{RELEASE}\n"));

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
    f.write("proc/sys/fs/binfmt_misc/qemu-x", &entry("enabled", "POCF"));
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
    f.write("proc/sys/fs/binfmt_misc/qemu-x", &entry("enabled", "POC"));
    assert_eq!(binfmt(&proc), Ok(()));
    f.write("proc/sys/fs/binfmt_misc/qemu-x", &entry("disabled", "F"));
    assert_eq!(binfmt(&proc), Ok(()));
    f.write("proc/sys/fs/binfmt_misc/qemu-x", &entry("enabled", "F"));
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

#[test]
fn preflight_nsdelegate_and_features_have_no_override() {
    let f = Fixture::new("nsdelegate");
    f.cover_all();
    let every = HostOverrides {
        allow_runner_swap: true,
        allow_module_autoload: true,
        allow_supplementary_groups: true,
        allow_binfmt_interpreters: true,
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
        &format!("enabled\ninterpreter {}\nflags: F\n", interpreter.display()),
    );
    let refused = check(&f.sources(), HostOverrides::default()).expect_err("refused");
    let ids: Vec<&str> = refused.iter().map(HostGap::id).collect();
    assert_eq!(
        ids,
        [
            "module-autoload",
            "supplementary-groups",
            "binfmt-interpreter"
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
    assert_eq!(one(modules), ["supplementary-groups", "binfmt-interpreter"]);
    let groups = HostOverrides {
        allow_supplementary_groups: true,
        ..HostOverrides::default()
    };
    assert_eq!(one(groups), ["module-autoload", "binfmt-interpreter"]);
    let binfmt = HostOverrides {
        allow_binfmt_interpreters: true,
        ..HostOverrides::default()
    };
    assert_eq!(one(binfmt), ["module-autoload", "supplementary-groups"]);
    let swap = HostOverrides {
        allow_runner_swap: true,
        ..HostOverrides::default()
    };
    assert_eq!(one(swap).len(), 3);
    // All three: run, and say what was let through.
    let every = HostOverrides {
        allow_module_autoload: true,
        allow_supplementary_groups: true,
        allow_binfmt_interpreters: true,
        ..HostOverrides::default()
    };
    let overridden = check(&f.sources(), every).expect("overridden");
    assert_eq!(overridden.len(), 3);
    for (o, name) in overridden.iter().zip([
        "allow_module_autoload",
        "allow_supplementary_groups",
        "allow_binfmt_interpreters",
    ]) {
        assert!(o.to_string().starts_with(name), "{o}");
    }
    // An override that is not needed is not reported.
    f.cover_all();
    f.status(1000, 1000, "");
    fs::remove_file(f.path("proc/sys/fs/binfmt_misc/qemu-x")).expect("rm");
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
        &format!("enabled\ninterpreter {}\nflags: F\n", interpreter.display()),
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
    let release = |r: &str| f.write("proc/sys/kernel/osrelease", &format!("{r}\n"));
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
        f.write("proc/self/mountinfo", &root("77", "/root"));
        refused(
            &f,
            "/ is mount 77 (root /root), the host init's is mount 46",
        );
        f.write("proc/self/mountinfo", &root("46", "/srv/jail"));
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
    assert_eq!(
        root_mount("46 1 0:37 /root / rw - btrfs x rw\n30 46 0:26 / /sys rw - sysfs x rw\n"),
        Some((String::from("46"), String::from("/root")))
    );
    // The last mount on `/` hides the earlier ones.
    assert_eq!(
        root_mount("46 1 0:37 /root / rw - btrfs x rw\n90 46 0:50 / / rw - tmpfs x rw\n"),
        Some((String::from("90"), String::from("/")))
    );
    for none in [
        "",
        "30 1 0:26 / /sys rw - sysfs x rw\n",
        "46 1 0:37 /root",
        "46 1 0:37 / /x\\040y rw",
    ] {
        assert_eq!(root_mount(none), None, "{none:?}");
    }
}

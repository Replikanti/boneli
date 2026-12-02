//! The Landlock domain of a program (ADR-047): a program is never the
//! runner's own binary, through `spawn` and through `Anchor::exec`, on
//! every kind of root, and everything of the container's own still runs.

use std::ffi::OsString;
use std::fs::File;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};

use boneli_sys::seccomp::Row;
use boneli_sys::{
    Anchor, AnchorSpec, Cgroup, Child, Error, ExecSpec, ExitStatus, Features, Hostname, InsidePath,
    Missing, Mount, Root, Spec, Stdio, Step, spawn,
};

use crate::support::domain::xattrs;
use crate::support::rootfs::{self, Fixture, inside};
use crate::support::{self, Output, cgroup, dev_null, ids, pipe, probe, wait_bounded};

/// Where the test's own files are in the root's layer.
pub const OWN: &str = "/own";
/// What the shells of the probe exit with.
pub const SHELL_EXIT: i32 = 42;
/// Shells the probe runs as they are: from the read-only bind of `/usr`,
/// the root's layer and the writable overlay's lower directory.
pub const SHELLS: [&str; 3] = ["/bin/sh", "/own/sh", "/work2/sh"];
/// The writable directories: a tmpfs, the workspace (a writable bind under
/// `spawn`, a tmpfs in a container) and the writable overlay.
pub const WORKSPACES: [&str; 3] = ["/tmp", "/workspace", "/work2"];

/// The six ways a program is the runner's binary without the domain.
const WAYS: [&str; 6] = [
    "/proc/self/exe",
    "/own/self",
    "/own/thread-self",
    "/own/one",
    "/own/self.sh",
    "/own/interp",
];

/// An ELF program that asks for `interp`: the headers, the path and no
/// code; only its interpreter is ever opened.
fn elf_with_interp(interp: &str) -> Vec<u8> {
    const VADDR: u64 = 0x40_0000;
    let machine: u16 = if cfg!(target_arch = "x86_64") {
        62 // EM_X86_64
    } else {
        183 // EM_AARCH64
    };
    let path_at: u64 = 64 + 2 * 56;
    let path_len = interp.len() as u64 + 1;
    let mut out = Vec::new();
    out.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]);
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out.extend_from_slice(&machine.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&VADDR.to_le_bytes()); // e_entry
    out.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
    out.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
    out.extend_from_slice(&0u32.to_le_bytes()); // e_flags
    for half in [64u16, 56, 2, 64, 0, 0] {
        out.extend_from_slice(&half.to_le_bytes());
    }
    let mut phdr = |kind: u32, flags: u32, offset: u64, size: u64, align: u64| {
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        for word in [offset, VADDR + offset, VADDR + offset, size, size, align] {
            out.extend_from_slice(&word.to_le_bytes());
        }
    };
    phdr(3, 4, path_at, path_len, 1); // PT_INTERP, R
    phdr(1, 5, 0, path_at + path_len, 0x1_0000); // PT_LOAD, R+X
    out.extend_from_slice(interp.as_bytes());
    out.push(0);
    out
}

/// Writes the test's files into a layer.
fn plant(layer: &Path) {
    let own = layer.join(OWN.trim_start_matches('/'));
    std::fs::create_dir(&own).expect("mkdir own");
    for (name, to) in [
        ("self", "/proc/self/exe"),
        ("thread-self", "/proc/thread-self/exe"),
        ("one", "/proc/1/exe"),
        // A control: a symlink to a program of the container.
        ("link", "/own/sh"),
    ] {
        symlink(to, own.join(name)).expect("symlink");
    }
    executable(Path::new("/bin/sh"), &own.join("sh"));
    for (name, bytes) in [
        ("self.sh", b"#!/proc/self/exe\n".to_vec()),
        ("interp", elf_with_interp("/proc/self/exe")),
        ("no-interp", elf_with_interp("/own/absent")),
        ("ok.sh", format!("#!/own/sh\nexit {SHELL_EXIT}\n").into()),
    ] {
        let draft = own.join(format!("{name}.draft"));
        std::fs::write(&draft, bytes).expect("write into the layer");
        executable(&draft, &own.join(name));
    }
}

/// Copies `from` to an executable `to` in a process of its own: a file this
/// process has written cannot be executed (ETXTBSY) while a sandbox another
/// test started meanwhile still holds a copy of the descriptor.
fn executable(from: &Path, to: &Path) {
    // A process forked while another test vacates the run's cgroup would
    // stay behind in it.
    cgroup::parent();
    let status = std::process::Command::new("install")
        .args(["-m", "755"])
        .args([from, to])
        .status()
        .expect("run install");
    assert!(status.success(), "install {}: {status}", to.display());
}

/// The kinds of root a program can have.
#[derive(Debug, Clone, Copy)]
enum Kind {
    /// A read-only bind of one layer.
    Bind,
    /// A read-only overlay of two layers.
    Overlay,
    /// A read-only bind of one layer that is a tmpfs.
    Tmpfs,
}

const KINDS: [Kind; 3] = [Kind::Bind, Kind::Overlay, Kind::Tmpfs];

/// A directory on the host's `/dev/shm`, removed on drop.
struct Shm(PathBuf);

impl Drop for Shm {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A fixture with the test's files in its layers.
struct Case {
    fixture: Fixture,
    layers: Vec<PathBuf>,
    _shm: Option<Shm>,
    /// Whether its roots hold the writable overlay at `/work2`.
    overlay: bool,
}

impl Case {
    /// A case whose roots hold the writable overlay.
    fn new(kind: Kind) -> Case {
        Case::build(kind, true)
    }

    /// A case without the writable overlay, for a `spawn` that fails. The
    /// overlay's unmount at the child's exit syncs the whole host file
    /// system before the report pipe ends, and `spawn` waits for that end,
    /// so beside other writers it runs into its setup timeout (#165). An
    /// exec joined to an anchor does not: the anchor keeps the overlay.
    fn plain(kind: Kind) -> Case {
        Case::build(kind, false)
    }

    fn build(kind: Kind, overlay: bool) -> Case {
        let fixture = Fixture::new("exec-domain");
        let (layers, shm) = match kind {
            Kind::Bind => (vec![fixture.layer.clone()], None),
            Kind::Overlay => {
                let top = fixture.tree().dir("layers/top");
                std::fs::write(top.join("top"), b"").expect("write the top layer");
                (vec![fixture.layer.clone(), top], None)
            }
            Kind::Tmpfs => {
                static COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
                let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let dir = format!("/dev/shm/boneli-exec-domain-{}-{n}", std::process::id());
                let shm = Shm(PathBuf::from(dir));
                std::fs::create_dir(&shm.0).expect("mkdir on /dev/shm");
                assert_eq!(fs_type(&shm.0), libc::TMPFS_MAGIC, "/dev/shm");
                // The fixture's mounts already hold the binds it returns.
                rootfs::base_layer(&shm.0);
                (vec![shm.0.clone()], Some(shm))
            }
        };
        plant(&layers[0]);
        for d in ["lower", "upper", "work"] {
            fixture.tree().dir(&format!("overlay/{d}"));
        }
        let lower = fixture.tree().path().join("overlay/lower/sh");
        executable(Path::new("/bin/sh"), &lower);
        Case {
            fixture,
            layers,
            _shm: shm,
            overlay,
        }
    }

    fn root(&self, mut mounts: Vec<Mount>, cwd: InsidePath) -> Root {
        let dir = |d: &str| self.fixture.tree().path().join("overlay").join(d);
        if self.overlay {
            mounts.push(Mount::Overlay {
                lower: dir("lower"),
                upper: dir("upper"),
                work: dir("work"),
                target: inside("/work2"),
            });
        }
        let mut root = self.fixture.root_with(self.layers.clone(), mounts);
        root.hostname = Hostname::new(rootfs::HOSTNAME).expect("hostname");
        root.cwd = cwd;
        root
    }

    /// The root of a `spawn`.
    fn spawn_root(&self) -> Root {
        // Not `/`, so that the rule is seen to name the root and not the
        // working directory.
        self.root(self.fixture.mounts(), inside("/workspace"))
    }

    /// An anchor's spec.
    fn anchor_spec<'a>(&self, uid: u32, cg: &'a Cgroup) -> AnchorSpec<'a> {
        let root = self.root(self.fixture.anchor_mounts(), InsidePath::root());
        let fill_at = root.mounts.len();
        AnchorSpec {
            ids: ids(uid, uid),
            root,
            fill_at,
            pins: Vec::new(),
            cgroup: cg,
            setup_timeout: support::SETUP_TIMEOUT,
        }
    }

    /// An anchor, resumed.
    fn anchor(&self, uid: u32, cg: &Cgroup) -> Anchor {
        let anchor = Anchor::create(&self.anchor_spec(uid, cg));
        resumed(anchor.unwrap_or_else(|e| panic!("create: {e}")))
    }
}

fn resumed(mut anchor: Anchor) -> Anchor {
    anchor
        .fill()
        .expect("at the fill point")
        .resume()
        .unwrap_or_else(|e| panic!("resume: {e}"));
    anchor
}

fn fs_type(path: &Path) -> i64 {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("no NUL");
    // SAFETY: an all-zero statfs is valid storage for statfs to fill.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: the path is NUL-terminated and st valid storage.
    assert_eq!(unsafe { libc::statfs(c.as_ptr(), &mut st) }, 0);
    st.f_type as i64
}

/// The plain case's roots hold no writable overlay, every other case's
/// one; both hold every other mount of the fixture.
#[test]
#[ignore = "host: cgroup v2 delegation (the fixture's harness)"]
fn plain_case_has_no_writable_overlay() {
    let overlays = |case: &Case| {
        let n = |root: Root| {
            (root.mounts.iter())
                .filter(|m| matches!(m, Mount::Overlay { .. }))
                .count()
        };
        (n(case.spawn_root()), case.spawn_root().mounts.len())
    };
    let (with, plain) = (Case::new(Kind::Bind), Case::plain(Kind::Bind));
    let (n_with, all_with) = overlays(&with);
    let (n_plain, all_plain) = overlays(&plain);
    assert_eq!((n_with, n_plain), (1, 0));
    assert_eq!(all_plain + 1, all_with);
}

/// How a program is started.
enum Entry<'a> {
    Spawn(&'a Case, u32, &'a Cgroup),
    Exec(&'a Anchor),
}

impl Entry<'_> {
    fn start(
        &self,
        program: &str,
        args: &[&str],
        env: &[(&str, &str)],
        out: OwnedFd,
        err: OwnedFd,
    ) -> Result<Child, Error> {
        let program = PathBuf::from(program);
        let args = args.iter().map(OsString::from).collect();
        let env = env
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect();
        let stdio = Stdio {
            stdin: dev_null(),
            stdout: out,
            stderr: err,
        };
        match self {
            Entry::Spawn(case, uid, cgroup) => spawn(&Spec {
                program,
                args,
                env,
                stdio,
                ids: ids(*uid, *uid),
                setup_timeout: support::SETUP_TIMEOUT,
                root: case.spawn_root(),
                cgroup,
            }),
            Entry::Exec(anchor) => anchor.exec(
                &ExecSpec {
                    program,
                    args,
                    env,
                    cwd: inside("/workspace"),
                    setup_timeout: support::SETUP_TIMEOUT,
                },
                stdio,
            ),
        }
    }

    /// Fails the test if a `spawn` would get a writable overlay; an exec
    /// joined to an anchor may (see [`Case::plain`]).
    fn assert_no_writable_overlay(&self, label: &str) {
        if let Entry::Spawn(case, ..) = self {
            let root = case.spawn_root();
            assert!(
                !root
                    .mounts
                    .iter()
                    .any(|m| matches!(m, Mount::Overlay { .. })),
                "{label}: the spawn's root holds a writable overlay"
            );
        }
    }

    /// This test binary as a probe; `program` is where it is expected.
    fn probe(&self, program: &str, action: &str) -> Result<support::Probe, Error> {
        let (out_r, out_w) = pipe();
        let (err_r, err_w) = pipe();
        let mut child = self.start(
            program,
            &["--exact", "probe", "--nocapture", "--quiet"],
            &[(probe::ACTION_VAR, action)],
            out_w,
            err_w,
        )?;
        let reader = std::thread::spawn(move || read_all(err_r));
        let stdout = read_all(out_r);
        let status = wait_bounded(&mut child, support::PROBE_HANG_BOUND);
        Ok(support::parse_probe(Output {
            status,
            stdout,
            stderr: reader.join().expect("stderr reader"),
            denials: child.denials(),
        }))
    }
}

fn read_all(fd: OwnedFd) -> String {
    let mut buf = Vec::new();
    File::from(fd).read_to_end(&mut buf).expect("read a pipe");
    String::from_utf8_lossy(&buf).into_owned()
}

/// What a program that is the runner's binary could change: the inode's
/// identity, mode, owner, size, times and attributes.
type HostFile = (Vec<i64>, Vec<(Vec<u8>, Vec<u8>)>);

fn host_file(path: &Path) -> HostFile {
    let m = std::fs::metadata(path).expect("stat the runner's binary");
    let numbers = vec![
        m.ino() as i64,
        m.mode() as i64,
        m.uid() as i64,
        m.gid() as i64,
        m.size() as i64,
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    ];
    (numbers, xattrs(path))
}

/// Runs `check` for `spawn` and for an exec joined to an anchor, on every
/// kind of root, for inside ids 0 and 999; `spawn` with the writable overlay
/// only if `overlay` (see [`Case::plain`]).
fn every_entry(overlay: bool, check: &mut dyn FnMut(&str, &Entry<'_>)) {
    let _runs = support::shared();
    for kind in KINDS {
        for uid in [0, 999] {
            let case = Case::build(kind, overlay);
            let cg = cgroup::sandbox("exec-domain");
            check(
                &format!("{kind:?} uid {uid} spawn"),
                &Entry::Spawn(&case, uid, &cg),
            );
            cg.destroy().expect("destroy");
            // An overlay's work directory serves one mount at a time.
            let case = Case::new(kind);
            let cg = cgroup::sandbox("exec-domain");
            let anchor = case.anchor(uid, &cg);
            check(&format!("{kind:?} uid {uid} exec"), &Entry::Exec(&anchor));
            drop(anchor);
            cg.destroy().expect("destroy");
        }
    }
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock ABI 2"]
fn a_program_is_never_the_runners_binary() {
    let exe = std::env::current_exe().expect("current_exe");
    let before = host_file(&exe);
    let mut failures = Vec::new();
    every_entry(false, &mut |label, entry| {
        // Every spawn here fails after the mounts (see Case::plain).
        entry.assert_no_writable_overlay(label);
        for way in WAYS {
            match entry.probe(way, "own-exe") {
                Err(Error::Setup {
                    step: Step::Exec,
                    index: 0,
                    errno: libc::EACCES,
                }) => {}
                Err(e) => failures.push(format!("{label} {way}: {e}")),
                Ok(p) => failures.push(format!("{label} {way} ran: {}", p.raw)),
            }
        }
        // The controls: the same kinds of file that name something else.
        // The binary itself, as the container's own file, runs.
        match entry.probe("/own/no-interp", "own-exe") {
            Err(Error::Setup {
                step: Step::Exec,
                errno: libc::ENOENT,
                ..
            }) => {}
            other => failures.push(format!(
                "{label} no-interp: {:?}",
                other.map(|p| p.raw).map_err(|e| e.to_string())
            )),
        }
        for program in ["/own/link", "/own/ok.sh"] {
            match entry.start(program, &["-c", "exit 42"], &[], dev_null(), dev_null()) {
                Err(e) => failures.push(format!("{label} {program}: {e}")),
                Ok(mut child) => {
                    let status = wait_bounded(&mut child, support::PROBE_HANG_BOUND);
                    if status != ExitStatus::Exited(SHELL_EXIT) {
                        failures.push(format!("{label} {program}: {status:?}"));
                    }
                }
            }
        }
        let p = entry
            .probe(rootfs::PROBE, "own-exe")
            .unwrap_or_else(|e| panic!("{label}: {e}"));
        p.assert_ok();
        // Through the container's read-only bind of it.
        assert_eq!(p.get("chmod"), libc::EROFS.to_string(), "{label}");
        assert_eq!(p.get("setxattr"), libc::EROFS.to_string(), "{label}");
    });
    let after = host_file(&exe);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(after, before, "the runner's binary changed");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock ABI 2"]
fn the_containers_own_programs_run() {
    let exit = format!("exit={SHELL_EXIT}");
    let mut want: Vec<(String, String)> = vec![
        ("Seccomp".into(), "2".into()),
        ("NoNewPrivs".into(), "1".into()),
        ("layer script".into(), exit.clone()),
        ("loader".into(), exit.clone()),
        ("again".into(), "exit=0".into()),
        ("memfd by name".into(), exit.clone()),
        ("memfd by execveat".into(), exit.clone()),
        ("attach".into(), "0".into()),
        ("mem".into(), "0".into()),
        ("mem back".into(), "7".into()),
        ("detach".into(), "0".into()),
        ("exe link".into(), "0".into()),
        ("traced exec stopped".into(), "1".into()),
        ("traced exec".into(), exit.clone()),
    ];
    for path in SHELLS {
        want.push((format!("shell {path}"), exit.clone()));
    }
    for dir in WORKSPACES {
        for (key, value) in [
            ("copied", &exit[..]),
            ("script", &exit[..]),
            ("rename", "0"),
            ("link", "0"),
            ("rename-program", "0"),
            ("moved", &exit[..]),
            ("rename-dir", "0"),
        ] {
            want.push((format!("{key} {dir}"), value.into()));
        }
    }
    want.sort();
    every_entry(true, &mut |label, entry| {
        let p = entry
            .probe(rootfs::PROBE, "domain-inside")
            .unwrap_or_else(|e| panic!("{label}: {e}"));
        p.assert_ok();
        let mut got = p.lines.clone();
        got.sort();
        assert_eq!(got, want, "{label}: {}", p.raw);
        // Nothing of this was answered by the seccomp policy instead.
        assert_eq!(p.denials.failed(), None, "{label}");
        // (clone3 always gets its ENOSYS, and the libc falls back).
        let only_clone3 = p.denials.entries().iter().all(|d| d.row == Row::Clone3);
        assert!(only_clone3, "{label}: {:?}", p.denials);
    });
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock ABI 2"]
fn further_domains_fit_and_hold() {
    // As in `executable`: no process before the run's cgroup is vacated.
    cgroup::parent();
    let host = support::run_probe_host("domain-layers", &[]);
    host.assert_ok();
    let limit: u32 = host.get("layers").parse().expect("a number");
    assert!(limit > 1, "{}", host.raw);
    assert_eq!(host.get("end"), libc::E2BIG.to_string(), "{}", host.raw);
    every_entry(true, &mut |label, entry| {
        let p = entry
            .probe(rootfs::PROBE, "domain-layers")
            .unwrap_or_else(|e| panic!("{label}: {e}"));
        p.assert_ok();
        // The program's own domain takes exactly one.
        assert_eq!(p.get("layers"), (limit - 1).to_string(), "{label}");
        assert_eq!(p.get("end"), libc::E2BIG.to_string(), "{label}");
        // And the workload's domains hold: /usr is allowed, the layer not.
        assert_eq!(p.get("usr"), format!("exit={SHELL_EXIT}"), "{label}");
        assert_eq!(p.get("layer"), format!("errno={}", libc::EACCES), "{label}");
    });
}

/// A filter of this thread that answers `nr` with `errno`, only where
/// argument `arg.0` is `arg.1` if one is given.
fn refuse(nr: libc::c_long, arg: Option<(u32, u32)>, errno: i32) {
    let insn = |code: u32, jt: u8, jf: u8, k: u32| libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    };
    let load = libc::BPF_LD | libc::BPF_W | libc::BPF_ABS;
    let equal = libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K;
    let answer = libc::BPF_RET | libc::BPF_K;
    let (at, value) = arg.map_or((0, nr as u32), |(i, v)| (16 + 8 * i, v));
    let program = [
        insn(load, 0, 0, 0),
        insn(equal, 0, 3, nr as u32),
        insn(load, 0, 0, at),
        insn(equal, 0, 1, value),
        insn(answer, 0, 0, libc::SECCOMP_RET_ERRNO | errno as u32),
        insn(answer, 0, 0, libc::SECCOMP_RET_ALLOW),
    ];
    let prog = libc::sock_fprog {
        len: program.len() as u16,
        filter: program.as_ptr().cast_mut(),
    };
    // SAFETY: PR_SET_NO_NEW_PRIVS takes plain integers; it is per thread.
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    assert_eq!(rc, 0, "no_new_privs");
    // SAFETY: prog points at valid instructions for the call's duration;
    // without TSYNC the filter is this thread's.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_SET_MODE_FILTER,
            0,
            &prog as *const libc::sock_fprog,
        )
    };
    assert_eq!(rc, 0, "seccomp: {}", std::io::Error::last_os_error());
}

/// A call to refuse, with the argument it is refused for.
type Refused = (libc::c_long, Option<(u32, u32)>);

const CREATE: Refused = (libc::SYS_landlock_create_ruleset, None);
const RULE: Refused = (libc::SYS_landlock_add_rule, None);
const RESTRICT: Refused = (libc::SYS_landlock_restrict_self, None);
const FILTER: Refused = (libc::SYS_seccomp, Some((0, libc::SECCOMP_SET_MODE_FILTER)));
/// The open of the root: no other code opens with exactly these flags.
const OPEN_ROOT: Refused = (
    libc::SYS_openat,
    Some((
        2,
        (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u32,
    )),
);
const SET_NO_NEW_PRIVS: Refused = (libc::SYS_prctl, Some((0, libc::PR_SET_NO_NEW_PRIVS as u32)));

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock ABI 2"]
fn the_spawn_fails_closed_at_every_call() {
    let _runs = support::shared();
    // Every spawn here fails after the mounts (see Case::plain).
    let case = Case::plain(Kind::Bind);
    assert!(
        !case
            .spawn_root()
            .mounts
            .iter()
            .any(|m| matches!(m, Mount::Overlay { .. })),
        "the spawn's root holds a writable overlay"
    );
    let pod_case = Case::new(Kind::Bind);
    let pod_cg = cgroup::sandbox("exec-domain");
    let pod = pod_case.anchor(0, &pod_cg);
    let setup = |step, index, errno| Error::Setup { step, index, errno };
    let domain = |index, errno| setup(Step::ExecDomain, index, errno);
    let cases: [(&[Refused], Error); 9] = [
        // Each call of the step, with the errno it gave.
        (&[CREATE], domain(0, libc::EPERM)),
        (&[OPEN_ROOT], domain(1, libc::EPERM)),
        (&[RULE], domain(2, libc::EPERM)),
        (&[RESTRICT], domain(3, libc::EPERM)),
        // The domain comes before the filter and after no_new_privs: of two
        // refused calls the report names the first the child made.
        (&[RESTRICT, FILTER], domain(3, libc::EPERM)),
        (&[CREATE, FILTER], domain(0, libc::EPERM)),
        (&[FILTER], setup(Step::Seccomp, 0, libc::EPERM)),
        (
            &[CREATE, SET_NO_NEW_PRIVS],
            setup(Step::NoNewPrivs, 0, libc::EPERM),
        ),
        (&[SET_NO_NEW_PRIVS], setup(Step::NoNewPrivs, 0, libc::EPERM)),
    ];
    let cg = cgroup::sandbox("exec-domain");
    for (refused, want) in &cases {
        for entry in [Entry::Spawn(&case, 0, &cg), Entry::Exec(&pod)] {
            let result = std::thread::scope(|s| {
                s.spawn(|| {
                    for &(nr, arg) in *refused {
                        refuse(nr, arg, libc::EPERM);
                    }
                    entry.start("/bin/sh", &["-c", "exit 0"], &[], dev_null(), dev_null())
                })
                .join()
                .expect("the refused thread")
            });
            let label = match entry {
                Entry::Spawn(..) => "spawn",
                Entry::Exec(_) => "exec",
            };
            match result {
                Err(got) => assert_eq!(got.to_string(), want.to_string(), "{label} {refused:?}"),
                Ok(_) => panic!("{label} {refused:?}: started"),
            }
        }
    }
    let shown = domain(0, libc::EOPNOTSUPP).to_string();
    assert!(
        shown.starts_with("setup step exec-domain (item 0) failed: "),
        "{shown}"
    );
    drop(pod);
    pod_cg.destroy().expect("destroy");
    cg.destroy().expect("destroy");
}

#[test]
#[ignore = "host: unprivileged user namespaces, cgroup v2 delegation, Landlock ABI 2"]
fn anchors_have_no_domain_and_the_probe_names_landlock() {
    let _runs = support::shared();
    let (first, second) = (Case::new(Kind::Bind), Case::new(Kind::Bind));
    let cg = cgroup::sandbox("exec-domain");
    std::thread::scope(|s| {
        s.spawn(|| {
            for (nr, arg) in [CREATE, RULE, RESTRICT] {
                refuse(nr, arg, libc::EOPNOTSUPP);
            }
            // No anchor makes one of the calls, a pod's first or a later.
            let pod = first.anchor(0, &cg);
            let later = resumed(
                pod.join(&second.anchor_spec(0, &cg))
                    .unwrap_or_else(|e| panic!("join: {e}")),
            );
            // A program does.
            for anchor in [&pod, &later] {
                let got = Entry::Exec(anchor).start("/bin/sh", &[], &[], dev_null(), dev_null());
                assert!(
                    matches!(
                        got,
                        Err(Error::Setup {
                            step: Step::ExecDomain,
                            index: 0,
                            errno: libc::EOPNOTSUPP
                        })
                    ),
                    "{:?}",
                    got.map(|c| c.pid())
                );
            }
            // A host without Landlock is refused by name before any spawn.
            let missing = Features::probe().expect_err("Landlock is refused");
            assert!(
                missing.iter().any(|m| matches!(
                    m,
                    Missing::LandlockUnavailable {
                        errno: libc::EOPNOTSUPP
                    }
                )),
                "{missing:?}"
            );
        })
        .join()
        .expect("the refused thread");
    });
    cg.destroy().expect("destroy");
}

//! The binary under test, scratch directories, its configuration, and for
//! the host tests the delegated cgroup with one child per started program.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use boneli_json::{Limits, Object, Value};
use boneli_sys::Parent;

/// A hang bound for anything a test waits for.
pub const HANG: Duration = Duration::from_secs(120);

pub fn boneli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_boneli"))
}

pub fn run(command: &mut Command) -> Output {
    command
        .stdin(Stdio::null())
        .output()
        .unwrap_or_else(|e| panic!("{command:?}: {e}"))
}

/// Every line of a log as its object.
pub fn events(stderr: &[u8]) -> Vec<Object> {
    let limits = Limits::new(1 << 20, 8, 1_000).expect("limits");
    stderr
        .split_inclusive(|&b| b == b'\n')
        .map(|line| match boneli_json::parse(line, &limits) {
            Ok(Value::Object(o)) => o,
            other => panic!("{:?} is {other:?}", String::from_utf8_lossy(line)),
        })
        .collect()
}

pub fn text(object: &Object, key: &str) -> String {
    object
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("no text {key} in {object:?}"))
        .to_owned()
}

/// A short private directory (the sockets below `work` need one), removed
/// on drop.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new() -> Scratch {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir()
            .canonicalize()
            .expect("the temp dir")
            .join(format!(
                "bct-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("mkdir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
        Scratch(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
        path
    }

    /// `work`, as [`config`] names it.
    pub fn work(&self) -> PathBuf {
        self.0.join("w")
    }

    /// The process directories in `work`.
    pub fn process_dirs(&self) -> usize {
        fs::read_dir(self.work())
            .expect("list")
            .filter(|e| {
                let name = e.as_ref().expect("an entry").file_name();
                name.to_string_lossy().starts_with("p-")
            })
            .count()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let removed = boneli_private_dir::remove_tree(&self.0);
        if !std::thread::panicking() {
            removed.expect("remove the scratch directory");
        }
    }
}

/// A whole configuration below `scratch`, with `adapter` in `[sandbox]`
/// and the overrides every host test of the Linux adapter but the
/// preflight's sets: they are about the test host, not about this program.
pub fn config(scratch: &Scratch, adapter: &str) -> String {
    config_in(scratch.path(), adapter)
}

/// [`config`] below `dir`.
pub fn config_in(dir: &Path, adapter: &str) -> String {
    let dir = dir.display();
    format!(
        "work = \"{dir}/w\"\n\
         [store]\nroot = \"{dir}/s\"\n\
         [images]\nroot = \"{dir}/i\"\n\
         [sandbox]\n{adapter}\n\
         [sandbox.linux]\nshim = \"{dir}/shim\"\n\
         [sandbox.linux.overrides]\n\
         allow_module_autoload = true\n\
         allow_supplementary_groups = true\n\
         allow_binfmt_interpreters = true\n\
         allow_yama_ptrace_scope = true\n\
         [egress]\nbinary = \"{dir}/egress\"\n"
    )
}

/// The binary the variable `var` names; a relative path is taken from the
/// workspace root.
pub fn named_binary(var: &str) -> PathBuf {
    let named = std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            panic!("this test needs {var} (CLAUDE.md, \"Host tests (boneli-cli)\")")
        });
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(named);
    path.canonicalize()
        .unwrap_or_else(|e| panic!("{var} {}: {e}", path.display()))
}

/// Copies the shim to where [`config`] has it. Through a child, so that no
/// other test's fork holds a write descriptor to a file that is executed.
pub fn install_shim(scratch: &Scratch) -> PathBuf {
    let to = scratch.path().join("shim");
    let status = Command::new("install")
        .args(["-m", "0755"])
        .arg(named_binary("BONELI_SHIM_BINARY"))
        .arg(&to)
        .status()
        .expect("run install");
    assert!(status.success());
    to
}

/// A program where [`config`] has the egress, for a `boneli` that starts
/// none.
pub fn stub_egress(scratch: &Scratch) -> PathBuf {
    let path = scratch.file("egress", b"#!/bin/sh\nexit 1\n");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// Held by each host test that runs the fixture replica's whole line
/// (`boneli run`, `boneli debug` twice, `boneli onboard`, `boneli case
/// build` and `boneli bench` twice): one at a time, so the stage times each
/// prints are its own and not seven runs' sharing the host's cores, and so
/// at most one line's pods are up at once.
pub fn one_fixture_line() -> MutexGuard<'static, ()> {
    static LINE: Mutex<()> = Mutex::new(());
    LINE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Set to `self` in a delegated scope of the run's own (CLAUDE.md, "Host
/// tests"); the variable of `boneli-sys`'s harness.
const TEST_CGROUP_VAR: &str = "BONELI_SYS_TEST_CGROUP";

/// The delegated cgroup of this run, emptied into `leaf/` once, as in the
/// other crates' harnesses.
fn parent() -> &'static Path {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        let mode = std::env::var(TEST_CGROUP_VAR).unwrap_or_default();
        assert_eq!(
            mode, "self",
            "host tests need {TEST_CGROUP_VAR}=self in a delegated scope of their own \
             (systemd-run --user --scope -p Delegate=yes, CLAUDE.md \"Host tests\")"
        );
        let own = boneli_cli::cgroup::own().expect("the own cgroup");
        if own.file_name().is_some_and(|n| n == "leaf") {
            let up = own.parent().expect("leaf/ has a parent");
            if Parent::open(up).is_ok() {
                return up.to_path_buf();
            }
        }
        let parent = Parent::vacate_and_delegate(&own)
            .unwrap_or_else(|e| panic!("delegate {}: {e}", own.display()));
        parent.path().to_path_buf()
    })
}

/// A cgroup for one program, which is alone in it as `boneli` asks. What
/// is left in it is killed on drop.
pub struct Cgroup(PathBuf);

impl Cgroup {
    pub fn new() -> Cgroup {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = parent().join(format!(
            "cli-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).expect("make a cgroup");
        Cgroup(dir)
    }

    /// `program args`, started in here: a shell moves itself and becomes
    /// the program, so the pid is the program's.
    pub fn command(&self, program: &Path, args: &[&str]) -> Command {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "echo $$ > \"$0/cgroup.procs\" && exec \"$@\""])
            .arg(&self.0)
            .arg(program)
            .args(args);
        command
    }

    /// The cgroups in here by name, with whether a process is in each.
    pub fn children(&self) -> BTreeMap<String, bool> {
        fs::read_dir(&self.0)
            .expect("list the cgroup")
            .map(|e| e.expect("an entry"))
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| {
                let events = fs::read_to_string(e.path().join("cgroup.events")).unwrap_or_default();
                (
                    e.file_name().to_string_lossy().into_owned(),
                    events.contains("populated 1"),
                )
            })
            .collect()
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = fs::write(self.0.join("cgroup.kill"), "1");
        let until = Instant::now() + HANG;
        while fs::read_to_string(self.0.join("cgroup.events"))
            .is_ok_and(|e| e.contains("populated 1"))
            && Instant::now() < until
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        for child in self.children().keys() {
            let _ = fs::remove_dir(self.0.join(child));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

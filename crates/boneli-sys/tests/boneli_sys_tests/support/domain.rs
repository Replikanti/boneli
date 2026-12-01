//! The probe side of `exec_domain.rs` (ADR-047).

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use boneli_sys::{Abi, AccessFs, AccessNet, Ruleset, Scope};

use super::probe::{errno, fail, put};
use crate::exec_domain::{OWN, SHELL_EXIT, SHELLS, WORKSPACES};

/// How a program ended: `exit=<n>`, `signal=<n>`, or `errno=<n>` where it
/// did not start.
fn ran(command: &mut Command) -> String {
    use std::os::unix::process::ExitStatusExt;
    match command.status() {
        Ok(s) => match (s.code(), s.signal()) {
            (Some(code), _) => format!("exit={code}"),
            (None, Some(signal)) => format!("signal={signal}"),
            (None, None) => "unknown".to_string(),
        },
        Err(e) => format!("errno={}", e.raw_os_error().unwrap_or(-1)),
    }
}

/// `program -c "exit SHELL_EXIT"`.
fn shell(program: &str) -> String {
    ran(Command::new(program).args(["-c", &format!("exit {SHELL_EXIT}")]))
}

fn rc(rc: i64) -> String {
    if rc < 0 { errno() } else { 0 }.to_string()
}

fn io<T>(r: std::io::Result<T>) -> i32 {
    r.err().map_or(0, |e| e.raw_os_error().unwrap_or(-1))
}

fn must<T>(what: &str, r: std::io::Result<T>) -> T {
    r.unwrap_or_else(|e| fail(3, &format!("{what}: {e}")))
}

/// What a program that is the runner's own binary would do to it: nothing
/// that outlives the call but its change time, which the test compares.
pub fn own_exe() {
    use std::os::unix::fs::MetadataExt;
    let path = c"/proc/self/exe";
    let mode = must("stat", std::fs::metadata("/proc/self/exe")).mode();
    // SAFETY: the path is NUL-terminated.
    let r = unsafe { libc::chmod(path.as_ptr(), mode & 0o7777) };
    put("chmod", &rc(r.into()));
    let name = c"user.boneli-exec-domain";
    // SAFETY: every pointer is NUL-terminated or of the length passed.
    let r = unsafe { libc::setxattr(path.as_ptr(), name.as_ptr(), b"1".as_ptr().cast(), 1, 0) };
    put("setxattr", &rc(r.into()));
    // SAFETY: as above.
    unsafe { libc::removexattr(path.as_ptr(), name.as_ptr()) };
}

/// Everything a program may still do in its domain, without one failing
/// step ending the probe.
pub fn inside() {
    let status = must("status", std::fs::read_to_string("/proc/self/status"));
    for key in ["Seccomp", "NoNewPrivs"] {
        let value = status
            .lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
            .unwrap_or_else(|| fail(3, &format!("no {key}")));
        put(key, value.trim());
    }
    // Programs of every kind of mount: the root's layer, the read-only bind
    // of /usr, the tmpfs, the workspace and the writable overlay.
    for path in SHELLS {
        put(&format!("shell {path}"), &shell(path));
    }
    let image = must("read the shell", std::fs::read(format!("{OWN}/sh")));
    for dir in WORKSPACES {
        let path = format!("{dir}/copied");
        must("copy", std::fs::write(&path, &image));
        must(
            "chmod",
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)),
        );
        put(&format!("copied {dir}"), &shell(&path));
        let script = format!("{dir}/script");
        must(
            "write",
            std::fs::write(&script, format!("#!/bin/sh\nexit {SHELL_EXIT}\n")),
        );
        must(
            "chmod",
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)),
        );
        put(&format!("script {dir}"), &ran(&mut Command::new(&script)));
        renames(dir);
    }
    put(
        "layer script",
        &ran(&mut Command::new(format!("{OWN}/ok.sh"))),
    );
    // The loader as a program, and a program that runs itself again
    // through its own /proc/self/exe.
    let maps = must("maps", std::fs::read_to_string("/proc/self/maps"));
    let loader = maps
        .lines()
        .filter_map(|l| l.split_whitespace().nth(5))
        .find(|p| p.rsplit('/').next().is_some_and(|n| n.starts_with("ld-")))
        .unwrap_or_else(|| fail(3, "no loader mapped"));
    let mut by_loader = Command::new(loader);
    by_loader.args([
        format!("{OWN}/sh"),
        "-c".into(),
        format!("exit {SHELL_EXIT}"),
    ]);
    put("loader", &ran(&mut by_loader));
    put(
        "again",
        &ran(Command::new("/proc/self/exe").args(["--exact", "no-such-test"])),
    );
    memfds(&image);
    debugger();
}

/// Renames and hard links into another directory, as git does with its
/// object files, and a program executed after its move.
fn renames(dir: &str) {
    let at = |p: &str| format!("{dir}/{p}");
    for d in ["a", "b", "c"] {
        must("mkdir", std::fs::create_dir(at(d)));
    }
    must("write", std::fs::write(at("a/f"), b"x"));
    must("write", std::fs::write(at("a/g"), b"x"));
    put(
        &format!("rename {dir}"),
        &io(std::fs::rename(at("a/f"), at("b/f"))).to_string(),
    );
    put(
        &format!("link {dir}"),
        &io(std::fs::hard_link(at("a/g"), at("b/g"))).to_string(),
    );
    put(
        &format!("rename-program {dir}"),
        &io(std::fs::rename(at("script"), at("c/moved"))).to_string(),
    );
    put(
        &format!("moved {dir}"),
        &ran(&mut Command::new(at("c/moved"))),
    );
    put(
        &format!("rename-dir {dir}"),
        &io(std::fs::rename(at("a"), at("b/a"))).to_string(),
    );
}

/// A program from a memfd, by its `/proc/self/fd` name and by `execveat`.
fn memfds(image: &[u8]) {
    // Not close-on-exec: a script or a shell has no use for it, and the
    // child must find it.
    // SAFETY: the name is NUL-terminated.
    let fd = unsafe { libc::memfd_create(c"program".as_ptr(), 0) };
    if fd < 0 {
        fail(3, &format!("memfd_create: errno {}", errno()));
    }
    let path = format!("/proc/self/fd/{fd}");
    must("fill the memfd", std::fs::write(&path, image));
    put("memfd by name", &shell(&path));
    let exit = CString::new(format!("exit {SHELL_EXIT}")).expect("no NUL");
    let argv = [
        c"sh".as_ptr(),
        c"-c".as_ptr(),
        exit.as_ptr(),
        std::ptr::null(),
    ];
    let envp = [std::ptr::null::<libc::c_char>()];
    // SAFETY: the child calls only execveat and _exit.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // SAFETY: both arrays are NULL-terminated and point at
        // NUL-terminated strings; the empty path names the descriptor.
        unsafe {
            libc::syscall(
                libc::SYS_execveat,
                fd,
                c"".as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
                libc::AT_EMPTY_PATH,
            )
        };
        // SAFETY: _exit ends the child.
        unsafe { libc::_exit(errno()) };
    }
    put("memfd by execveat", &format!("exit={}", exited(pid)));
}

/// The exit code of a child, or 256 and the raw status where it has none.
fn exited(pid: i32) -> i32 {
    let mut status = 0;
    // SAFETY: status is valid storage; pid is this process's child.
    if unsafe { libc::waitpid(pid, &mut status, 0) } != pid {
        fail(3, &format!("waitpid: errno {}", errno()));
    }
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        256 + status
    }
}

/// What gdb does: attach to a child of its own, read and write its memory,
/// read its `exe`, and start a traced program.
fn debugger() {
    static MARK: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
    // SAFETY: the child only waits for a signal.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        loop {
            // SAFETY: pause only waits for a signal.
            unsafe { libc::pause() };
        }
    }
    // SAFETY: ptrace attaches to this process's child.
    let r = unsafe { libc::ptrace(libc::PTRACE_ATTACH, pid, 0, 0) };
    put("attach", &rc(r));
    if r == 0 {
        let mut status = 0;
        // SAFETY: status is valid storage; pid is this process's child.
        unsafe { libc::waitpid(pid, &mut status, 0) };
        use std::os::unix::fs::FileExt;
        let mem = std::fs::File::options()
            .read(true)
            .write(true)
            .open(format!("/proc/{pid}/mem"));
        let at = MARK.as_ptr() as u64;
        let mut back = [0u8; 4];
        let wrote = mem.and_then(|m| {
            m.write_all_at(&7i32.to_ne_bytes(), at)?;
            m.read_exact_at(&mut back, at)
        });
        put("mem", &io(wrote).to_string());
        put("mem back", &i32::from_ne_bytes(back).to_string());
        // SAFETY: the child is stopped and traced by this thread.
        let r = unsafe { libc::ptrace(libc::PTRACE_DETACH, pid, 0, 0) };
        put("detach", &rc(r));
    }
    put(
        "exe link",
        &io(std::fs::read_link(format!("/proc/{pid}/exe"))).to_string(),
    );
    // SAFETY: the child is this process's.
    unsafe { libc::kill(pid, libc::SIGKILL) };
    exited(pid);

    let program = CString::new(format!("{OWN}/sh")).expect("no NUL");
    let exit = CString::new(format!("exit {SHELL_EXIT}")).expect("no NUL");
    let argv = [
        program.as_ptr(),
        c"-c".as_ptr(),
        exit.as_ptr(),
        std::ptr::null(),
    ];
    let envp = [std::ptr::null::<libc::c_char>()];
    // SAFETY: the child calls only ptrace, execve and _exit.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        // SAFETY: PTRACE_TRACEME takes no memory.
        unsafe { libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) };
        // SAFETY: both arrays are NULL-terminated and point at
        // NUL-terminated strings.
        unsafe { libc::execve(program.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
        // SAFETY: _exit ends the child.
        unsafe { libc::_exit(errno()) };
    }
    let mut status = 0;
    // SAFETY: status is valid storage; pid is this process's child.
    unsafe { libc::waitpid(pid, &mut status, 0) };
    let stopped = libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == libc::SIGTRAP;
    put("traced exec stopped", if stopped { "1" } else { "0" });
    if stopped {
        // SAFETY: the child is stopped and traced by this thread.
        unsafe { libc::ptrace(libc::PTRACE_CONT, pid, 0, 0) };
        put("traced exec", &format!("exit={}", exited(pid)));
    }
}

/// How many domains this process can still put itself in, each allowing
/// execution beneath `/usr` only, the errno that ends it, and what its
/// programs do then. A host run gives the kernel's limit.
pub fn layers() {
    let abi = Abi::current().unwrap_or_else(|e| fail(3, &format!("Landlock: {e}")));
    let mut count = 0;
    let end = loop {
        let mut rules = Ruleset::new(abi, AccessFs::EXECUTE, AccessNet(0), Scope(0))
            .unwrap_or_else(|e| fail(3, &format!("ruleset: {e}")));
        // The loader is beneath /lib64 where that is no symlink.
        for path in ["/usr", "/lib", "/lib64", "/bin"] {
            if Path::new(path).exists() {
                rules
                    .allow_path(Path::new(path), AccessFs::EXECUTE)
                    .unwrap_or_else(|e| fail(3, &format!("rule {path}: {e}")));
            }
        }
        match rules.restrict_self() {
            Ok(()) => count += 1,
            Err(boneli_sys::Error::Sys { errno, .. }) => break errno,
            Err(e) => fail(3, &format!("restrict_self: {e}")),
        }
        if count > 64 {
            fail(3, "more than 64 domains");
        }
    };
    put("layers", &count.to_string());
    put("end", &end.to_string());
    put("usr", &shell("/bin/sh"));
    if Path::new(OWN).exists() {
        put("layer", &shell(&format!("{OWN}/sh")));
    }
}

/// The extended attributes of a host file, names and values.
pub fn xattrs(path: &Path) -> Vec<(Vec<u8>, Vec<u8>)> {
    let c = CString::new(path.as_os_str().as_bytes()).expect("no NUL");
    let mut names = [0u8; 4096];
    // SAFETY: names is valid writable memory of the length passed.
    let n = unsafe { libc::listxattr(c.as_ptr(), names.as_mut_ptr().cast(), names.len()) };
    assert!(n >= 0, "listxattr: {}", std::io::Error::last_os_error());
    names[..n as usize]
        .split_inclusive(|&b| b == 0)
        .map(|name| {
            let key = CString::from_vec_with_nul(name.to_vec()).expect("a name");
            let mut value = [0u8; 4096];
            // SAFETY: value is valid writable memory of the length passed.
            let n = unsafe {
                libc::getxattr(
                    c.as_ptr(),
                    key.as_ptr(),
                    value.as_mut_ptr().cast(),
                    value.len(),
                )
            };
            assert!(n >= 0, "getxattr: {}", std::io::Error::last_os_error());
            (key.into_bytes(), value[..n as usize].to_vec())
        })
        .collect()
}

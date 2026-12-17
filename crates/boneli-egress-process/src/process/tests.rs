//! The adapter on a fake egress: a shell script in the binary's place, so
//! every case writes exactly the bytes the test names. The real binary is
//! `tests/`'s.

use super::*;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::AtomicU32;
use std::time::Instant;

/// A start record as the egress writes it.
const START: &str = "start t=0 v=1 unix_ms=1 allow=a.example:443 nat64=-";

/// A hang bound for anything a test waits for.
const HANG: Duration = Duration::from_secs(120);

/// A short private directory of the test's own, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir()
            .canonicalize()
            .expect("the temp dir")
            .join(format!(
                "bep-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir(&dir).expect("mkdir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("chmod");
        Scratch(dir)
    }

    /// An adapter over a fake egress that runs `script`, in which `$D` is
    /// this directory and `$1` to `$#` are the arguments.
    fn egress(&self, script: &str) -> EgressProcess {
        EgressProcess::new(self.config(script))
    }

    fn config(&self, script: &str) -> EgressProcessConfig {
        let binary = self.0.join("fake");
        let text = format!("#!/bin/sh\nD={}\n{script}\n", self.0.display());
        write_executable(&binary, text.as_bytes());
        EgressProcessConfig {
            binary,
            sockets: self.0.clone(),
            nat64_prefixes: Vec::new(),
        }
    }

    /// Waits until the fake made the file `name`.
    fn wait_for(&self, name: &str) {
        let until = Instant::now() + HANG;
        while !self.0.join(name).exists() {
            assert!(Instant::now() < until, "the fake never made {name}");
            thread::sleep(Duration::from_millis(2));
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Writes the script through a child, so this process never holds a write
/// descriptor to it: one that another test's fork inherited until its exec
/// would make the exec of the script fail with ETXTBSY.
fn write_executable(file: &Path, data: &[u8]) {
    let mut child = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(file)
        .stdin(Stdio::piped())
        .spawn()
        .expect("start the writer");
    child
        .stdin
        .take()
        .expect("the writer's stdin")
        .write_all(data)
        .expect("feed the writer");
    assert!(child.wait().expect("the writer").success());
}

fn hosts() -> Vec<String> {
    vec![String::from("a.example:443")]
}

fn detail(error: EgressError) -> String {
    match error {
        EgressError::Failed { detail } => detail,
        other => panic!("{other:?}"),
    }
}

/// The log is what the proxy wrote, byte for byte: bytes that are no
/// record, and a last line without its `\n`.
#[test]
fn stored_log_is_byte_for_byte() {
    let scratch = Scratch::new();
    let egress = scratch.egress(&format!(
        "printf '{START}\\n\\000\\377 not a record\\n\\nrefused t=1 id=1 host=cut'\n\
         : > \"$D/written\"\nexec sleep 600"
    ));
    let session = egress.open(&hosts()).expect("open");
    scratch.wait_for("written");
    let finished = egress.finish(&session).expect("finish");
    let mut want = format!("{START}\n").into_bytes();
    want.extend_from_slice(b"\x00\xff not a record\n\nrefused t=1 id=1 host=cut");
    assert_eq!(finished.log, want);
    assert_eq!(finished.end, SessionEnd::Whole);
}

/// What `open` starts the binary with: the socket, every host and every
/// operator's prefix, in order, and no environment.
#[test]
fn arguments_and_an_empty_environment() {
    let scratch = Scratch::new();
    let mut config = scratch.config(&format!(
        "printf '%s\\n' \"$@\" > \"$D/args\"\nprintf '%s' \"${{CARGO_MANIFEST_DIR-unset}}\" > \"$D/env\"\n\
         echo '{START}'\nexec sleep 600"
    ));
    config.nat64_prefixes = vec![String::from("64:ff9b::/96")];
    let egress = EgressProcess::new(config);
    let two = [String::from("a.example:443"), String::from("b.example:443")];
    let session = egress.open(&two).expect("open");
    let socket = scratch.0.join("e1.sock");
    assert_eq!(session.broker.name.as_str(), EGRESS_BROKER);
    assert_eq!(Path::new(&session.broker.socket), socket);
    assert_eq!(
        fs::read_to_string(scratch.0.join("args")).expect("args"),
        format!(
            "--socket\n{}\n--allow\na.example:443\n--allow\nb.example:443\n--nat64-prefix\n64:ff9b::/96\n",
            socket.display()
        )
    );
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    assert_eq!(
        fs::read_to_string(scratch.0.join("env")).expect("env"),
        "unset"
    );
}

/// A log of exactly the cap is whole; one byte more ends the proxy, fails
/// `close` and hands back the prefix of the cap, marked.
#[test]
fn log_cap_is_inclusive() {
    assert_eq!(MAX_LOG_BYTES, 67_108_864, "ADR-093, D8");
    let rest = MAX_LOG_BYTES - START.len() - 1;
    for (extra, want) in [(0, SessionEnd::Whole), (1, SessionEnd::Truncated)] {
        let scratch = Scratch::new();
        let egress = scratch.egress(&format!(
            "echo '{START}'\nhead -c {} /dev/zero\n: > \"$D/written\"\nexec sleep 600",
            rest + extra
        ));
        let session = egress.open(&hosts()).expect("open");
        let pid = lock(&lock(&egress.sessions)["egress-1"].proxy.child).id();
        if extra == 0 {
            scratch.wait_for("written");
        } else {
            // Ended at the cap, not at `finish`.
            let until = Instant::now() + HANG;
            while !fs::read_to_string(format!("/proc/{pid}/stat"))
                .map_or(true, |s| s.contains(") Z "))
            {
                assert!(Instant::now() < until, "the egress runs on past the cap");
                thread::sleep(Duration::from_millis(2));
            }
        }
        let finished = egress.finish(&session).expect("finish");
        assert_eq!(finished.end, want, "{extra} past the cap");
        assert_eq!(finished.log.len(), MAX_LOG_BYTES);
        assert!(finished.log.starts_with(START.as_bytes()));
        let zeros = [0; READ_BYTES];
        assert!(
            finished.log[START.len() + 1..]
                .chunks(READ_BYTES)
                .all(|c| c == &zeros[..c.len()])
        );
    }
    // Through the port: an error, on a short cap.
    let scratch = Scratch::new();
    let config = scratch.config(&format!("echo '{START}'\necho x\nexec sleep 600"));
    let egress = EgressProcess::with_bounds(
        config,
        Bounds {
            log_bytes: START.len() + 2,
            ready: HANG,
        },
    );
    let session = egress.open(&hosts()).expect("open");
    let until = Instant::now() + HANG;
    while !lock(&egress.sessions)["egress-1"].proxy.drain.is_finished() {
        assert!(Instant::now() < until, "the drain runs on past the cap");
        thread::sleep(Duration::from_millis(2));
    }
    let why = detail(egress.close(&session).expect_err("a cut log"));
    assert!(why.contains("cut"), "{why}");
}

/// More than a pipe holds, written while nobody finishes the session.
#[test]
fn drain_never_blocks_the_egress() {
    let scratch = Scratch::new();
    let egress = scratch.egress(&format!(
        "echo '{START}'\nhead -c 1048576 /dev/zero\nhead -c 1048576 /dev/zero >&2\n\
         : > \"$D/written\"\nexec sleep 600"
    ));
    let session = egress.open(&hosts()).expect("open");
    scratch.wait_for("written");
    let finished = egress.finish(&session).expect("finish");
    assert_eq!(finished.log.len(), START.len() + 1 + 1_048_576);
    assert_eq!(finished.end, SessionEnd::Whole);
}

/// An egress that ends, or says something else, before its start record:
/// `open` fails with its status and what it wrote on standard error.
#[test]
fn egress_exit_before_start_is_reported() {
    for (script, want) in [
        (
            "echo 'the allowlist is empty' >&2; exit 2",
            vec!["exit status: 2", "the allowlist is empty"],
        ),
        ("printf 'start t=0 v=1'; exit 1", vec!["exit status: 1"]),
        (
            "echo 'start t=0 v=2 unix_ms=1'; exec sleep 600",
            vec!["no start record of version 1"],
        ),
        (
            // Standard error first: the adapter ends it once the log ends.
            "echo gone >&2; exec >&-; exec sleep 600",
            vec!["before its start record", "gone"],
        ),
    ] {
        let scratch = Scratch::new();
        let egress = scratch.egress(script);
        let why = detail(egress.open(&hosts()).expect_err(script));
        for text in want {
            assert!(why.contains(text), "{script}: {why}");
        }
        let none_left = lock(&egress.sessions).is_empty();
        assert!(none_left, "{script}");
    }
    let scratch = Scratch::new();
    let mut config = scratch.config("");
    config.binary = scratch.0.join("missing");
    let why = detail(
        EgressProcess::new(config)
            .open(&hosts())
            .expect_err("no binary"),
    );
    assert!(why.contains("missing"), "{why}");
}

/// No start record within the bound: an error, and the process is gone.
#[test]
fn egress_ready_bound() {
    assert_eq!(READY_BOUND, Duration::from_secs(60));
    let scratch = Scratch::new();
    let config = scratch.config("echo $$ > \"$D/pid\"\nprintf 'start '\nexec sleep 600");
    let egress = EgressProcess::with_bounds(
        config,
        Bounds {
            log_bytes: MAX_LOG_BYTES,
            ready: Duration::from_secs(3),
        },
    );
    let why = detail(egress.open(&hosts()).expect_err("never ready"));
    assert!(why.contains("within 3s"), "{why}");
    // On a starved host the fake may have been ended before its first line.
    if let Ok(pid) = fs::read_to_string(scratch.0.join("pid"))
        && !pid.trim().is_empty()
    {
        assert!(
            !Path::new(&format!("/proc/{}", pid.trim())).exists(),
            "the egress {pid} still runs"
        );
    }
}

/// An egress that ends while the session is open: `close` fails and names
/// its status, `finish` hands the log back.
#[test]
fn egress_exit_mid_phase_keeps_the_log() {
    let script = format!("echo '{START}'\necho late\necho 'log failed' >&2\nexit 3");
    for port in [true, false] {
        let scratch = Scratch::new();
        let egress = scratch.egress(&script);
        let session = egress.open(&hosts()).expect("open");
        let until = Instant::now() + HANG;
        while !lock(&egress.sessions)["egress-1"].proxy.drain.is_finished() {
            assert!(Instant::now() < until, "the fake egress runs on");
            thread::sleep(Duration::from_millis(2));
        }
        if port {
            let why = detail(egress.close(&session).expect_err("ended by itself"));
            assert!(why.contains("exit status: 3"), "{why}");
            assert!(why.contains("log failed"), "{why}");
        } else {
            let finished = egress.finish(&session).expect("finish");
            assert_eq!(finished.log, format!("{START}\nlate\n").into_bytes());
            assert_eq!(
                finished.end,
                SessionEnd::Exited {
                    status: String::from("exit status: 3"),
                    stderr: String::from("log failed\n"),
                }
            );
        }
        // Ended once, by either.
        assert_eq!(egress.finish(&session), Err(EgressError::UnknownSession));
        assert_eq!(egress.close(&session), Err(EgressError::UnknownSession));
    }
}

/// A socket path of 107 bytes is used; 108 is refused before anything
/// starts.
#[test]
fn socket_path_length_bound() {
    for (length, ok) in [(MAX_SOCKET_BYTES, true), (MAX_SOCKET_BYTES + 1, false)] {
        let scratch = Scratch::new();
        let mut config = scratch.config(&format!(": > \"$D/ran\"\necho '{START}'\nexec sleep 600"));
        let used = scratch.0.as_os_str().len() + "/".len() + "/e1.sock".len();
        config.sockets = scratch.0.join("d".repeat(length - used));
        fs::create_dir(&config.sockets).expect("mkdir");
        let egress = EgressProcess::new(config);
        match egress.open(&hosts()) {
            Ok(session) => {
                assert!(ok, "{length} bytes were used");
                assert_eq!(session.broker.socket.len(), length);
            }
            Err(e) => {
                assert!(!ok, "{length} bytes: {e:?}");
                assert!(detail(e).contains("107"));
                assert!(!scratch.0.join("ran").exists());
            }
        }
    }
}

/// What lies at the socket's path stays, whatever it is, and nothing is
/// started over it.
#[test]
fn existing_socket_is_never_removed() {
    let scratch = Scratch::new();
    let egress = scratch.egress(&format!(": > \"$D/ran\"\necho '{START}'\nexec sleep 600"));
    let file = scratch.0.join("e1.sock");
    fs::write(&file, "theirs").expect("write");
    let link = scratch.0.join("e2.sock");
    std::os::unix::fs::symlink("nowhere", &link).expect("symlink");
    for path in [&file, &link] {
        let why = detail(egress.open(&hosts()).expect_err("taken"));
        assert!(why.contains("exists already"), "{why}");
        assert!(fs::symlink_metadata(path).is_ok());
    }
    assert!(!scratch.0.join("ran").exists());
    // The next name is free.
    egress.open(&hosts()).expect("open");
}

/// `finish` takes its own socket away, and a drop ends what is open.
#[test]
fn sessions_leave_nothing_behind() {
    let scratch = Scratch::new();
    let egress = scratch.egress(&format!(
        "echo $$ >> \"$D/pids\"\n: > \"$2\"\necho '{START}'\nexec sleep 600"
    ));
    let first = egress.open(&hosts()).expect("open");
    let second = egress.open(&hosts()).expect("open");
    assert_ne!(first.id, second.id);
    assert!(Path::new(&first.broker.socket).exists());
    egress.close(&first).expect("close");
    assert!(!Path::new(&first.broker.socket).exists());
    assert!(Path::new(&second.broker.socket).exists());
    drop(egress);
    assert!(!Path::new(&second.broker.socket).exists());
    let pids = fs::read_to_string(scratch.0.join("pids")).expect("pids");
    assert_eq!(pids.lines().count(), 2);
    for pid in pids.lines() {
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "{pid} runs on"
        );
    }
}

#[test]
fn stderr_keeps_its_tail() {
    let text: Vec<u8> = (0..20_000u32).map(|n| (n % 251) as u8).collect();
    assert_eq!(tail(&text[..], 5_000), text[15_000..]);
    assert_eq!(tail(&text[..], 20_000), text);
    assert_eq!(tail(&b""[..], 5), b"");
}

//! The command with a stand-in for the refresh, and the identity check on
//! scratch directories.

use super::*;

use std::cell::RefCell;
use std::os::unix::fs::{PermissionsExt, symlink};

use boneli_https::Sha256;
use boneli_tuf::{Report, Step};

use crate::log::tests::{Lines, text};
use crate::work::tests::Scratch;

/// Sigstore's root v16, the pin of `boneli-tuf`'s live test, from that
/// crate's test data.
fn sigstore_root() -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../boneli-tuf/tests/data/sigstore-16.root.json");
    fs::read(path).expect("boneli-tuf's test data")
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn report(version: i64) -> Report {
    Report {
        root_version: version,
        timestamp_version: 2,
        snapshot_version: 3,
        targets_version: 4,
        sha256: [0xab; 32],
    }
}

/// A configuration below `scratch` with the roots `roots`, each with the
/// root file `root.json` and its pin.
fn configured(scratch: &Scratch, roots: &[RootName], root: &[u8]) -> PathBuf {
    let dir = scratch.path().display();
    let file = scratch.path().join("root.json");
    fs::write(&file, root).expect("write");
    let mut text = format!(
        "work = \"{dir}/w\"\n[store]\nroot = \"{dir}/s\"\n[images]\nroot = \"{dir}/i\"\n\
         [sandbox.linux]\nshim = \"{dir}/shim\"\n[egress]\nbinary = \"{dir}/egress\"\n\
         [trust]\nbase = \"{dir}/trust\"\n"
    );
    for name in roots {
        text.push_str(&format!(
            "[trust.{}]\ninitial_root = \"{dir}/root.json\"\npin = \"{}\"\n",
            name.name(),
            sha256_hex(root)
        ));
    }
    let path = scratch.path().join("boneli.toml");
    fs::write(&path, text).expect("write");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("chmod");
    path
}

/// What one run saw: the exit code, standard output, the log, and the
/// roots the stand-in was called for, in order.
struct Ran {
    code: u8,
    out: String,
    lines: Lines,
    called: Vec<RootName>,
}

fn run(
    config: &Path,
    root: Option<RootName>,
    refresher: &dyn Fn(RootName, &Refresh<'_>) -> Result<Outcome, RefreshError>,
) -> Ran {
    let called = RefCell::new(Vec::new());
    let (log, lines) = Lines::log();
    let mut out = Vec::new();
    let code = with(
        config,
        root,
        &|name, refresh| {
            called.borrow_mut().push(name);
            refresher(name, refresh)
        },
        &mut out,
        &log,
    );
    Ran {
        code,
        out: String::from_utf8(out).expect("UTF-8"),
        lines,
        called: called.into_inner(),
    }
}

fn ok(_: RootName, _: &Refresh<'_>) -> Result<Outcome, RefreshError> {
    Ok(Outcome::Updated(report(16)))
}

fn failing(name: RootName, _: &Refresh<'_>) -> Result<Outcome, RefreshError> {
    match name {
        RootName::Sigstore => Err(RefreshError {
            step: Step::Timestamp,
            detail: String::from("expired"),
        }),
        RootName::Github => Ok(Outcome::Unchanged(report(9))),
    }
}

#[test]
fn root_names_are_exact() {
    assert_eq!(RootName::from_name(b"sigstore"), Some(RootName::Sigstore));
    assert_eq!(RootName::from_name(b"github"), Some(RootName::Github));
    for name in [&b"Sigstore"[..], b"GitHub", b"both", b"", b"github\n"] {
        assert_eq!(RootName::from_name(name), None);
    }
    for root in ROOTS {
        Repository::parse(root.repository()).expect("a repository");
    }
}

/// Every configured root, sigstore first, each with its own directory,
/// repository and initial root; the start time read per refresh.
#[test]
fn both_run_in_order_with_their_inputs() {
    let scratch = Scratch::new();
    let root = sigstore_root();
    let config = configured(&scratch, &ROOTS, &root);
    let base = scratch.path().join("trust");
    let seen = RefCell::new(Vec::new());
    let ran = run(&config, None, &|name, refresh| {
        seen.borrow_mut().push((
            refresh.dir.to_path_buf(),
            refresh.repository.host().to_owned(),
            refresh.initial_root.sha256_hex().to_owned(),
            refresh.start_secs,
        ));
        ok(name, refresh)
    });
    assert_eq!(ran.code, EXIT_OK, "{:?}", ran.lines.events());
    assert_eq!(ran.called, ROOTS);
    let seen = seen.into_inner();
    let pin = sha256_hex(&root);
    assert_eq!(seen[0].0, base.join("sigstore"));
    assert_eq!(seen[0].1, "tuf-repo-cdn.sigstore.dev");
    assert_eq!(seen[1].0, base.join("github"));
    assert_eq!(seen[1].1, "tuf-repo.github.com");
    assert!(seen.iter().all(|s| s.2 == pin && s.3 > 1_700_000_000));
    let ab = "ab".repeat(32);
    assert_eq!(
        ran.out,
        format!(
            "sigstore: updated: root v16, timestamp v2, snapshot v3, targets v4, \
             trusted_root.json sha256 {ab}\ngithub: updated: root v16, timestamp v2, \
             snapshot v3, targets v4, trusted_root.json sha256 {ab}\n"
        )
    );
    let objects = ran.lines.objects();
    let refreshed: Vec<_> = objects
        .iter()
        .filter(|o| text(o, "event") == "trust.refreshed")
        .collect();
    assert_eq!(refreshed.len(), 2);
    assert_eq!(text(refreshed[0], "root"), "sigstore");
    assert_eq!(text(refreshed[0], "sha256"), ab);
}

#[test]
fn one_failure_does_not_skip_the_other() {
    let scratch = Scratch::new();
    let config = configured(&scratch, &ROOTS, &sigstore_root());
    let ran = run(&config, None, &failing);
    assert_eq!(ran.called, ROOTS);
    assert_eq!(ran.code, EXIT_FAILED);
    let lines: Vec<_> = ran.out.lines().collect();
    assert_eq!(lines[0], "sigstore: failed at timestamp");
    assert!(
        lines[1].starts_with("github: unchanged: root v9"),
        "{lines:?}"
    );
    let failed = ran
        .lines
        .objects()
        .into_iter()
        .find(|o| text(o, "event") == "trust.failed")
        .expect("a failure line");
    assert_eq!(text(&failed, "root"), "sigstore");
    assert_eq!(text(&failed, "step"), "timestamp");
    assert_eq!(text(&failed, "error"), "expired");
}

#[test]
fn exit_status_counts_failures() {
    let scratch = Scratch::new();
    let config = configured(&scratch, &ROOTS, &sigstore_root());
    let both = |_: RootName, _: &Refresh<'_>| -> Result<Outcome, RefreshError> {
        Err(RefreshError {
            step: Step::Lock,
            detail: String::from("busy"),
        })
    };
    for (root, refresher, code) in [
        (None, &ok as &dyn Fn(_, &Refresh<'_>) -> _, EXIT_OK),
        (None, &both, EXIT_FAILED),
        (Some(RootName::Github), &failing, EXIT_OK),
        (Some(RootName::Sigstore), &failing, EXIT_FAILED),
    ] {
        let ran = run(&config, root, refresher);
        assert_eq!(ran.code, code, "{root:?}");
        assert_eq!(ran.called.len(), if root.is_some() { 1 } else { 2 });
    }
}

/// `--root` names a root the file does not configure, the file has no
/// `[trust]` or no root in it: exit 2, nothing refreshed.
#[test]
fn unconfigured_root_is_refused() {
    let scratch = Scratch::new();
    let root = sigstore_root();
    for (roots, asked, want) in [
        (
            &[RootName::Sigstore][..],
            Some(RootName::Github),
            "--root github: trust.github is missing",
        ),
        (
            &[RootName::Github][..],
            Some(RootName::Sigstore),
            "--root sigstore: trust.sigstore is missing",
        ),
        (&[], None, "trust configures no root"),
        (&[], Some(RootName::Github), "--root github"),
    ] {
        let config = configured(&scratch, roots, &root);
        let ran = run(&config, asked, &ok);
        assert_eq!(ran.code, EXIT_CONFIG, "{roots:?} {asked:?}");
        assert!(ran.called.is_empty());
        assert!(ran.out.is_empty());
        let error = text(&ran.lines.objects()[0], "error");
        assert!(error.starts_with(want), "{error}");
    }
    // Only the one configured root runs without `--root`.
    let config = configured(&scratch, &[RootName::Github], &root);
    assert_eq!(run(&config, None, &ok).called, [RootName::Github]);
    // No `[trust]` at all.
    let text_without = fs::read_to_string(&config).expect("read");
    let text_without = &text_without[..text_without.find("[trust]").expect("a trust table")];
    fs::write(&config, text_without).expect("write");
    let ran = run(&config, None, &ok);
    assert_eq!(ran.code, EXIT_CONFIG);
    assert!(text(&ran.lines.objects()[0], "error").starts_with("trust is missing"));
}

/// The cap is read before `InitialRoot::new`: a root of exactly 65,536
/// bytes reaches the refresh, one byte more fails that root at the initial
/// root, and the other root still runs. A wrong pin fails there too.
#[test]
fn initial_root_size_cap() {
    let scratch = Scratch::new();
    let mut root = sigstore_root();
    root.resize(MAX_ROOT_BYTES, b' ');
    let config = configured(&scratch, &[RootName::Sigstore], &root);
    let ran = run(&config, None, &ok);
    assert_eq!(ran.code, EXIT_OK, "{:?}", ran.lines.objects());
    root.push(b' ');
    let config = configured(&scratch, &ROOTS, &root);
    let ran = run(&config, None, &ok);
    assert_eq!(ran.code, EXIT_FAILED);
    assert!(ran.called.is_empty());
    assert_eq!(
        ran.out,
        "sigstore: failed at initial root\ngithub: failed at initial root\n"
    );
    let error = text(&ran.lines.objects()[0], "error");
    assert_eq!(
        error,
        "trust.sigstore.initial_root: is larger than 65536 bytes"
    );
    // The bytes must hash to the pin.
    let config = configured(&scratch, &[RootName::Sigstore], &sigstore_root());
    fs::write(scratch.path().join("root.json"), b"{}").expect("write");
    let ran = run(&config, None, &ok);
    assert_eq!(ran.code, EXIT_FAILED);
    assert!(ran.called.is_empty());
    assert_eq!(ran.out, "sigstore: failed at initial root\n");
}

/// Both trust directories below `scratch/base`, `github` given by
/// `github`, which may make it an alias of something in `sigstore`.
fn layout(scratch: &Scratch, github: impl FnOnce(&Path)) -> Vec<(RootName, PathBuf)> {
    let base = scratch.path().join("base");
    fs::create_dir_all(base.join("sigstore/tuf")).expect("mkdir");
    github(&base);
    ROOTS
        .into_iter()
        .map(|r| (r, base.join(r.name())))
        .collect()
}

#[test]
fn sibling_layout_passes() {
    let scratch = Scratch::new();
    let dirs = layout(&scratch, |base| {
        fs::create_dir_all(base.join("github/tuf/x")).expect("mkdir");
        fs::write(base.join("sigstore/tuf/root.json"), "{}").expect("write");
    });
    check_apart(&dirs).expect("siblings");
    // Neither there yet, or one of them.
    let scratch = Scratch::new();
    let base = scratch.path().join("base");
    let dirs: Vec<_> = ROOTS
        .into_iter()
        .map(|r| (r, base.join(r.name())))
        .collect();
    check_apart(&dirs).expect("nothing there");
    fs::create_dir_all(base.join("github")).expect("mkdir");
    check_apart(&dirs).expect("one there");
}

#[test]
fn same_directory_twice_is_refused() {
    let scratch = Scratch::new();
    let dirs = layout(&scratch, |base| {
        symlink("sigstore", base.join("github")).expect("ln")
    });
    assert_eq!(
        check_apart(&dirs),
        Err(String::from(
            "the trust directories of sigstore and github are one directory"
        ))
    );
}

#[test]
fn directory_equal_to_the_others_tuf_is_refused() {
    let scratch = Scratch::new();
    let dirs = layout(&scratch, |base| {
        symlink("sigstore/tuf", base.join("github")).expect("ln");
    });
    assert_eq!(
        check_apart(&dirs),
        Err(String::from(
            "the trust directory of github lies in the tuf/ of the trust directory of sigstore"
        ))
    );
    // The other way round: sigstore's in github's.
    let scratch = Scratch::new();
    let base = scratch.path().join("base");
    fs::create_dir_all(base.join("github/tuf/a")).expect("mkdir");
    symlink("github/tuf/a", base.join("sigstore")).expect("ln");
    let dirs: Vec<_> = ROOTS
        .into_iter()
        .map(|r| (r, base.join(r.name())))
        .collect();
    let why = check_apart(&dirs).expect_err("an alias");
    assert!(
        why.starts_with("the trust directory of sigstore lies in"),
        "{why}"
    );
}

#[test]
fn directory_inside_the_others_tuf_is_refused() {
    let scratch = Scratch::new();
    let dirs = layout(&scratch, |base| {
        fs::create_dir_all(base.join("sigstore/tuf/a/b/c")).expect("mkdir");
        symlink("sigstore/tuf/a/b/c", base.join("github")).expect("ln");
    });
    let why = check_apart(&dirs).expect_err("three levels inside");
    assert!(why.contains("lies in the tuf/"), "{why}");
}

/// A symlink in `tuf/` that leads to the other directory is not followed,
/// so it does not make that directory an alias; the refresh writes no file
/// through it either.
#[test]
fn symlinks_in_tuf_are_not_followed() {
    let scratch = Scratch::new();
    let dirs = layout(&scratch, |base| {
        fs::create_dir(base.join("github")).expect("mkdir");
        symlink("../../github", base.join("sigstore/tuf/link")).expect("ln");
    });
    check_apart(&dirs).expect("a link is no directory of tuf/");
}

/// A `tuf/` that is a symlink, or a trust directory that is a file, is the
/// refresh's to refuse; the check does not walk it.
#[test]
fn what_is_no_tuf_directory_is_not_walked() {
    let scratch = Scratch::new();
    let dirs = layout(&scratch, |base| {
        fs::create_dir_all(base.join("elsewhere/a")).expect("mkdir");
        fs::create_dir(base.join("github")).expect("mkdir");
        symlink("../elsewhere", base.join("github/tuf")).expect("ln");
        fs::remove_dir(base.join("sigstore/tuf")).expect("rmdir");
        fs::write(base.join("sigstore/tuf"), "").expect("write");
    });
    check_apart(&dirs).expect("nothing to walk");
}

#[test]
fn tuf_walk_cap_is_inclusive() {
    let scratch = Scratch::new();
    let dirs = layout(&scratch, |base| {
        fs::create_dir(base.join("github")).expect("mkdir");
        fs::create_dir(base.join("sigstore/tuf/d")).expect("mkdir");
        for n in 0..MAX_TUF_ENTRIES - 2 {
            fs::write(base.join(format!("sigstore/tuf/{n}")), "").expect("write");
        }
        fs::write(base.join("sigstore/tuf/d/last"), "").expect("write");
    });
    check_apart(&dirs).expect("1,024 entries");
    let more = dirs[0].1.join("tuf/d/more");
    fs::write(&more, "").expect("write");
    let why = check_apart(&dirs).expect_err("1,025 entries");
    assert!(
        why.ends_with("holds more than 1024 entries, which is no TUF state"),
        "{why}"
    );
}

/// A directory that cannot be read, a trust directory or one in a `tuf/`,
/// refuses, never passes.
#[test]
fn unreadable_directories_fail_closed() {
    if fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(0) == 0 {
        return; // root reads it anyway
    }
    let scratch = Scratch::new();
    let dirs = layout(&scratch, |base| {
        fs::create_dir_all(base.join("sigstore/tuf/x")).expect("mkdir");
        fs::create_dir(base.join("github")).expect("mkdir");
    });
    let x = dirs[0].1.join("tuf/x");
    fs::set_permissions(&x, fs::Permissions::from_mode(0o000)).expect("chmod");
    let got = check_apart(&dirs);
    fs::set_permissions(&x, fs::Permissions::from_mode(0o700)).expect("chmod");
    let why = got.expect_err("unreadable");
    assert!(why.contains("Permission denied"), "{why}");
    // The base without search permission: neither trust directory can be
    // told.
    let base = scratch.path().join("base");
    fs::set_permissions(&base, fs::Permissions::from_mode(0o600)).expect("chmod");
    let got = check_apart(&dirs);
    fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).expect("chmod");
    let why = got.expect_err("no search permission");
    assert!(why.contains("Permission denied"), "{why}");
}

/// The check runs before each refresh, so a directory the first refresh
/// made counts for the second: here sigstore's refresh makes the folder
/// `github` leads to, inside its own `tuf/`, and github's refresh is
/// refused, not run.
#[test]
fn check_reruns_before_each_refresh() {
    let scratch = Scratch::new();
    let config = configured(&scratch, &ROOTS, &sigstore_root());
    let base = scratch.path().join("trust");
    fs::create_dir_all(base.join("sigstore")).expect("mkdir");
    symlink("sigstore/tuf/x", base.join("github")).expect("ln");
    let ran = run(&config, None, &|name, refresh| {
        fs::create_dir_all(refresh.dir.join("tuf/x")).expect("mkdir");
        ok(name, refresh)
    });
    assert_eq!(ran.called, [RootName::Sigstore]);
    assert_eq!(ran.code, EXIT_FAILED);
    assert!(
        ran.out.ends_with("github: failed at identity\n"),
        "{}",
        ran.out
    );
}

/// `work`, the stores and each root's `tuf/` and `lock` are compared again
/// before each refresh, as when the file was loaded (review of #346):
/// here sigstore's refresh leaves github's `tuf/` leading into the store,
/// and github's refresh is refused, not run, so its `.tmp-` sweep never
/// reaches the store's files.
#[test]
fn directories_apart_are_checked_before_each_refresh() {
    let scratch = Scratch::new();
    let config = configured(&scratch, &ROOTS, &sigstore_root());
    let base = scratch.path().join("trust");
    fs::create_dir_all(base.join("github")).expect("mkdir");
    fs::create_dir_all(scratch.path().join("s")).expect("mkdir");
    let store_file = scratch.path().join("s/.tmp-blob");
    fs::write(&store_file, b"kept").expect("write");
    let ran = run(&config, None, &|name, refresh| {
        if name == RootName::Sigstore {
            symlink(scratch.path().join("s"), base.join("github/tuf")).expect("ln");
        }
        ok(name, refresh)
    });
    assert_eq!(ran.called, [RootName::Sigstore]);
    assert_eq!(ran.code, EXIT_FAILED);
    assert!(
        ran.out.ends_with("github: failed at directories apart\n"),
        "{}",
        ran.out
    );
    let failed = ran.lines.objects();
    let failed = failed.last().expect("an event");
    assert_eq!(
        text(failed, "error"),
        "trust.base/github/tuf must not be the directory of store.root, \
         also with symlinks resolved and through bind mounts"
    );
    assert!(store_file.is_file());
}

/// Files of one `tuf/` that are files of the other (a hard link here, a
/// bind mount of the whole `tuf/` on a host) make the two one state, and
/// either root's remedy removes the other's: refused.
#[test]
fn shared_tuf_entries_are_refused() {
    let scratch = Scratch::new();
    let dirs = layout(&scratch, |base| {
        fs::create_dir_all(base.join("github/tuf")).expect("mkdir");
        fs::write(base.join("sigstore/tuf/root.json"), "{}").expect("write");
        fs::hard_link(
            base.join("sigstore/tuf/root.json"),
            base.join("github/tuf/root.json"),
        )
        .expect("link");
    });
    assert_eq!(
        check_apart(&dirs),
        Err(String::from(
            "the tuf/ of the trust directories of sigstore and github share an entry"
        ))
    );
}

/// The lock of one root is the other's lock, or a file in its `tuf/`:
/// refused, since one refresh would then hold the other's lock or remove
/// it with `tuf/`.
#[test]
fn shared_locks_are_refused() {
    for (target, want) in [
        (
            "sigstore/lock",
            "the trust directories of sigstore and github share their lock",
        ),
        (
            "sigstore/tuf/pin",
            "the lock of the trust directory of github lies in the tuf/ of the trust directory of sigstore",
        ),
    ] {
        let scratch = Scratch::new();
        let dirs = layout(&scratch, |base| {
            fs::create_dir(base.join("github")).expect("mkdir");
            fs::write(base.join("sigstore/lock"), "").expect("write");
            fs::write(base.join("sigstore/tuf/pin"), "").expect("write");
            fs::hard_link(base.join(target), base.join("github/lock")).expect("link");
        });
        assert_eq!(check_apart(&dirs), Err(String::from(want)), "{target}");
    }
    // A symlink, dangling or not: the refresh would follow it, and create
    // the file where a dangling one leads.
    for target in ["../sigstore/lock", "../sigstore/tuf/new"] {
        let scratch = Scratch::new();
        let dirs = layout(&scratch, |base| {
            fs::create_dir(base.join("github")).expect("mkdir");
            fs::write(base.join("sigstore/lock"), "").expect("write");
            symlink(target, base.join("github/lock")).expect("ln");
        });
        let why = check_apart(&dirs).expect_err(target);
        assert!(why.ends_with("github/lock: the lock is a symlink"), "{why}");
    }
}

/// `--root github` alone still checks Sigstore's directory, also when the
/// file configures no Sigstore root: its old `tuf/` is what that root's
/// remedy removes (ADR-095, D3).
#[test]
fn one_root_checks_both_directories() {
    let scratch = Scratch::new();
    let config = configured(&scratch, &[RootName::Github], &sigstore_root());
    let base = scratch.path().join("trust");
    fs::create_dir_all(base.join("github/tuf")).expect("mkdir");
    symlink("github/tuf", base.join("sigstore")).expect("ln");
    let ran = run(&config, Some(RootName::Github), &ok);
    assert!(ran.called.is_empty());
    assert_eq!(ran.code, EXIT_FAILED);
    assert_eq!(ran.out, "github: failed at identity\n");
}

/// Through a proxy the refresh takes the image store's longer setup
/// bound (ADR-039, D9; ADR-095, D2), without one `boneli-tuf`'s own.
#[test]
fn proxied_refreshes_wait_longer_to_set_up() {
    let proxied = Timeouts::new(IO_TIMEOUT, PROXIED_SETUP_TIMEOUT, 1_048_576).expect("valid");
    assert_eq!(timeouts(true), proxied);
    assert_eq!(timeouts(false), Timeouts::default());
    assert_ne!(proxied, Timeouts::default());
    let scratch = Scratch::new();
    let plain = configured(&scratch, &[RootName::Sigstore], &sigstore_root());
    let text = fs::read_to_string(&plain).expect("read");
    let with_proxy = scratch.path().join("proxied.toml");
    fs::write(
        &with_proxy,
        format!("{text}[tls]\nproxy = \"proxy.example:3128\"\n"),
    )
    .expect("write");
    fs::set_permissions(&with_proxy, fs::Permissions::from_mode(0o600)).expect("chmod");
    for (config, want) in [(&plain, Timeouts::default()), (&with_proxy, proxied)] {
        let seen = RefCell::new(None);
        let ran = run(config, None, &|name, refresh| {
            *seen.borrow_mut() = Some(refresh.timeouts);
            ok(name, refresh)
        });
        assert_eq!(ran.code, EXIT_OK, "{:?}", ran.lines.objects());
        assert_eq!(seen.into_inner(), Some(want), "{}", config.display());
    }
}

/// An initial root that is a FIFO fails that root at once instead of
/// waiting for a writer.
#[test]
fn a_fifo_initial_root_does_not_hang() {
    let scratch = Scratch::new();
    let config = configured(&scratch, &[RootName::Sigstore], &sigstore_root());
    let root = scratch.path().join("root.json");
    fs::remove_file(&root).expect("rm");
    let made = std::process::Command::new("mkfifo")
        .arg(&root)
        .status()
        .expect("run mkfifo");
    assert!(made.success());
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let ran = run(&config, None, &ok);
        let error = text(&ran.lines.objects()[0], "error");
        let _ = send.send((ran.code, ran.out, error));
    });
    let (code, out, error) = receive
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the run ended");
    assert_eq!(code, EXIT_FAILED);
    assert_eq!(out, "sigstore: failed at initial root\n");
    assert_eq!(error, "trust.sigstore.initial_root: must be a regular file");
}

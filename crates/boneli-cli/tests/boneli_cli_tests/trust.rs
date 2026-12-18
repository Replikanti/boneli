//! `boneli trust refresh` against the real TUF repositories, and its
//! identity check on bind mounts.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use boneli_cli::trust::{ROOTS, RootName, check_apart};

use crate::host::in_own_root;
use crate::support::{Scratch, boneli, config, events, run, text};

/// The pinned roots of `boneli-tuf`'s live tests (its `tests/data/README.md`
/// and ADR-041 D1): Sigstore's v16 and GitHub's v3, with their SHA-256.
const PINS: [(RootName, &str, &str); 2] = [
    (
        RootName::Sigstore,
        "sigstore-16.root.json",
        "27aea7e372aa7864065174f0661784fcf8b0e28b1dbfebeada31a0f1fb19167f",
    ),
    (
        RootName::Github,
        "github-3.root.json",
        "98cba97be9075bc98b2322de3de85fbd1b70ec7392991dfd2f53d215bede1a8d",
    ),
];

/// Both roots, from their pins into empty trust directories, then once
/// more, which finds both files current. Through the program itself, so
/// the configuration, the dial and the report lines are the operator's.
/// In `oci-acceptance` next to `boneli-tuf`'s own live tests.
#[test]
#[ignore = "network: refreshes both trusted roots from tuf-repo-cdn.sigstore.dev and tuf-repo.github.com"]
fn trust_refresh_live() {
    let scratch = Scratch::new();
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../boneli-tuf/tests/data");
    let mut file = config(&scratch, "");
    file.push_str(&format!(
        "[trust]\nbase = \"{}/trust\"\n",
        scratch.path().display()
    ));
    for (root, name, pin) in PINS {
        let bytes = fs::read(data.join(name)).expect("boneli-tuf's pinned root");
        let at = scratch.file(name, &bytes);
        file.push_str(&format!(
            "[trust.{}]\ninitial_root = \"{}\"\npin = \"{pin}\"\n",
            root.name(),
            at.display()
        ));
    }
    let file = scratch.file("boneli.toml", file.as_bytes());
    let refresh = |want: &str| {
        let begun = Instant::now();
        let out = run(boneli().args(["trust", "refresh", "--config"]).arg(&file));
        let took = begun.elapsed();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        print!("{took:?}\n{stdout}");
        let lines = events(&out.stderr);
        let dialed: Vec<_> = lines
            .iter()
            .filter(|l| text(l, "event") == "tls.dial")
            .map(|l| text(l, "host"))
            .collect();
        println!("dialed: {dialed:?}");
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let said: Vec<_> = stdout.lines().collect();
        assert_eq!(said.len(), 2, "{stdout}");
        for (line, root) in said.iter().zip(ROOTS) {
            assert!(
                line.starts_with(&format!("{}: {want}: ", root.name())),
                "{line}"
            );
        }
    };
    refresh("updated");
    for root in ROOTS {
        let installed = scratch
            .path()
            .join("trust")
            .join(root.name())
            .join("trusted_root.json");
        assert!(installed.is_file(), "{}", installed.display());
    }
    refresh("unchanged");
}

/// The trust directories at `/base`, in a root of this test's own.
fn trust_dirs() -> Vec<(RootName, PathBuf)> {
    ROOTS
        .into_iter()
        .map(|r| (r, Path::new("/base").join(r.name())))
        .collect()
}

/// A bind mount that makes one trust directory an alias of a directory in
/// the other's `tuf/` has a path no rule of `boneli-tuf` refuses (ADR-041,
/// known limit (1)); the identity check refuses it, and a bind of a
/// directory elsewhere passes.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn bind_mount_alias_is_refused() {
    let mounts = "mkdir -p base/sigstore/tuf/x/y base/github other
        mount --bind base/sigstore/tuf/x/y base/github";
    if !in_own_root("trust::bind_mount_alias_is_refused", mounts) {
        return;
    }
    let why = check_apart(&trust_dirs()).expect_err("an alias below tuf/");
    assert_eq!(
        why,
        "the trust directory of github lies in the tuf/ of the trust directory of sigstore"
    );
    for (source, want) in [
        ("/base/sigstore/tuf", "lies in the tuf/"),
        ("/base/sigstore", "are one directory"),
    ] {
        let status = std::process::Command::new("mount")
            .args(["--bind", source, "/base/github"])
            .status()
            .expect("run mount");
        assert!(status.success());
        let why = check_apart(&trust_dirs()).expect_err(source);
        assert!(why.contains(want), "{source}: {why}");
    }
    let status = std::process::Command::new("mount")
        .args(["--bind", "/other", "/base/github"])
        .status()
        .expect("run mount");
    assert!(status.success());
    check_apart(&trust_dirs()).expect("a bind of a directory elsewhere");
}

/// The two `tuf/` directories through bind mounts: one shared by both
/// roots, and GitHub's below Sigstore's, through a bind of GitHub's trust
/// directory as Sigstore's `tuf/` (a bind *inside* a `tuf/` is refused as
/// a mount there, `a_mount_inside_tuf_is_refused`). Neither trust
/// directory is the other, but either root's remedy would remove the
/// other's state (review of #346): refused.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn tuf_aliases_are_refused() {
    let mounts = "mkdir -p a/sigstore/tuf a/github/tuf b/sigstore/tuf b/github/tuf
        mount --bind a/github a/sigstore/tuf
        mount --bind b/github/tuf b/sigstore/tuf";
    if !in_own_root("trust::tuf_aliases_are_refused", mounts) {
        return;
    }
    for base in ["/a", "/b"] {
        let dirs: Vec<_> = ROOTS
            .into_iter()
            .map(|r| (r, Path::new(base).join(r.name())))
            .collect();
        assert_eq!(
            check_apart(&dirs),
            Err(String::from(
                "the tuf/ of the trust directories of sigstore and github share an entry"
            )),
            "{base}"
        );
    }
}

/// A mount inside a root's `tuf/`, here the run store bound below it
/// (review of #346): the refresh writes no mount there, and the remedy,
/// removing `tuf/`, would cross it and remove what the store holds. The
/// check refuses it before the refresh. A `tuf/` that is a file system of
/// its own, with directories in it, passes.
#[test]
#[ignore = "host: unprivileged user namespaces (unshare -Urm)"]
fn a_mount_inside_tuf_is_refused() {
    let mounts = "mkdir -p s/evidence a/sigstore/tuf/x a/github b/sigstore/tuf b/github/tuf
        : > a/sigstore/tuf/root.json; mount --bind s a/sigstore/tuf/x
        : > s/file; : > b/github/tuf/pin; mount --bind s/file b/github/tuf/pin
        mkdir -p c/sigstore/tuf c/github; mount -t tmpfs none c/sigstore/tuf; mkdir c/sigstore/tuf/d";
    if !in_own_root("trust::a_mount_inside_tuf_is_refused", mounts) {
        return;
    }
    let dirs = |base: &str| -> Vec<_> {
        ROOTS
            .into_iter()
            .map(|r| (r, Path::new(base).join(r.name())))
            .collect()
    };
    for (base, at) in [("/a", "/a/sigstore/tuf/x"), ("/b", "/b/github/tuf/pin")] {
        assert_eq!(
            check_apart(&dirs(base)),
            Err(format!(
                "{at}: a mount inside tuf/, which removing tuf/ would cross"
            )),
            "{base}"
        );
    }
    check_apart(&dirs("/c")).expect("a tuf/ of its own file system");
}

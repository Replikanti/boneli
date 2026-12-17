//! Getting a seed file into the database container (ADR-048, D3): the
//! `Sandbox` port gives an exec no input (its stdin is the container's
//! `/dev/null`, ADR-060) and only the first container has the workspace
//! (ADR-042, D2 and D4), so the adapter reads the file on the host with
//! `copy_out` and writes it into the container's `/tmp` as base64 chunks,
//! one exec argument each.
//!
//! A registered dump (ADR-056, D2) takes the same way: the adapter reads it
//! from the runner's host file one chunk at a time instead of from
//! `copy_out`, and the pod checks its exact size and its SHA-256 before the
//! restore (D4).
//!
//! Every command is the configured shell running one of [`SCRIPTS`], fixed
//! text; whatever comes from the source, the workspace or the adapter's
//! names reaches a script only as a positional argument.

/// The raw bytes of one chunk. Linux caps one exec argument at 32 pages,
/// 131,072 bytes with its NUL (`MAX_ARG_STRLEN`; measured: 131,071 bytes
/// run, 131,072 get E2BIG), and 4 KiB pages give the lowest such cap on
/// every target. Base64 of `k` bytes is `4·⌈k/3⌉` characters, and
/// `4·⌈k/3⌉ ≤ 131,071` gives `k ≤ 98,301` (32,767 × 3), which encodes to
/// 131,068 characters. At 98,304 bytes the encoding is 131,072 characters
/// and every full chunk fails. A multiple of 3, so only the last chunk
/// carries padding and the chunks decode one by one.
pub(crate) const CHUNK_BYTES: usize = 98_301;

/// Where the seed files go in the database container; made with mode 0700.
pub(crate) const DIRECTORY: &str = "/tmp/boneli-data";

/// `$0` of every script.
pub(crate) const NAME: &str = "boneli-data";

/// Keeps PostgreSQL's NOTICEs off every session the scripts open: they
/// count against `output_bytes`, and an exec that passes it fails (ADR-042
/// D2). A seed's `DROP ... IF EXISTS` or `--clean` dump prints one per
/// object. An operator's own `PGOPTIONS` stay in front.
macro_rules! quiet {
    () => {
        "PGOPTIONS=\"${PGOPTIONS:+$PGOPTIONS }-c client_min_messages=warning\"; export PGOPTIONS; "
    };
}

/// The size check both restores start with: a size that differs (a lost
/// chunk) removes the file and fails before the restore. busybox's `wc -c`
/// pads its count with blanks, so the count is read through `$(( ))`.
macro_rules! size_check {
    () => {
        concat!(
            "size=$(wc -c < \"$1\") && [ \"$(($size))\" -eq \"$2\" ] || ",
            "{ rm -f \"$1\"; echo \"boneli-data: $1 holds ${size:-no} bytes, expected $2\" >&2; exit 1; }; "
        )
    };
}

/// The digest check of a registered dump's restores, after the size check
/// (ADR-056, D4): the file's SHA-256 from the image's `sha256sum` must
/// equal `$4`, the registered digest, or the file is removed and the
/// restore never runs. `sha256sum < file` prints the digest, two blanks
/// and `-` in GNU coreutils and in busybox; the digest is the text up to
/// the first blank.
macro_rules! digest_check {
    () => {
        concat!(
            "sum=$(sha256sum < \"$1\") && sum=${sum%% *} && [ \"$sum\" = \"$4\" ] || ",
            "{ rm -f \"$1\"; echo \"boneli-data: $1 has SHA-256 ${sum:-none}, expected $4\" >&2; exit 1; }; "
        )
    };
}

/// How a restore runs (ADR-052, amending ADR-048 D3): its query results go
/// to `/dev/null`, and its error output goes through a pipe into `tail -c
/// 65536`, so only the last 64 KiB are passed on, where the error that
/// `ON_ERROR_STOP` or `--exit-on-error` stopped at is, and nothing in the
/// pod grows with it. A seed may print a warning per row; the whole would
/// pass `output_bytes` and fail a load that succeeded. 64 KiB is far more
/// than the last error with its context needs, and the acceptance's 1 MiB
/// of `output_bytes` is 16 times that.
///
/// The restore's own status leaves the pipe on descriptor 3, which only
/// the left side holds (POSIX sh has no `pipefail`): `restore_start!`,
/// the restore command, then `restore_end!`, which removes the file, also
/// when the restore failed, and exits with that status. The left side's
/// own error output goes into the pipe too: dash reports a killed restore
/// (`Killed`) there, and the report stays inside the 64 KiB.
macro_rules! restore_start {
    () => {
        "s=$( { { "
    };
}

/// See [`restore_start`]. With an argument, that command removes what the
/// restore leaves instead of `rm -f "$1"`.
macro_rules! restore_end {
    () => {
        restore_end!("rm -f \"$1\"")
    };
    ($cleanup:literal) => {
        concat!(
            " 2>&1 >/dev/null 3>&-; echo \"$?\" >&3; } 2>&1 | tail -c 65536 >&2 3>&-; } 3>&1 ); ",
            $cleanup,
            "; exit \"$s\""
        )
    };
}

/// psql with every argument from the adapter: `-X` skips any `.psqlrc` an
/// agent planted, `ON_ERROR_STOP` makes an error the exit status, `-A -t`
/// prints a value as it is. Arguments: `--dbname=<name>`, then `-c` and one
/// statement per pair, run in one session.
pub(crate) const PSQL: &str = concat!(quiet!(), "exec psql -X -q -A -t -v ON_ERROR_STOP=1 \"$@\"");

/// Makes the directory and an empty file. `$1`: the file. The file is
/// opened once, read and write (`<>`, which never waits on a FIFO), the
/// open descriptor must be a regular file, and it is emptied through
/// `/proc/self/fd/3`, the same file: a FIFO the container's own processes
/// made at the name fails the step at once instead of holding it until
/// its wall limit (ADR-087, D6; review run 3 of #317, finding 4).
pub(crate) const PREPARE: &str = "umask 077 && mkdir -p /tmp/boneli-data && exec 3<>\"$1\" && \
[ -f /proc/self/fd/3 ] && : > /proc/self/fd/3";

/// Appends one chunk, on the descriptor of one read and write open that
/// must be a regular file, as [`PREPARE`]. `$1`: the file; `$2`: the chunk
/// in base64.
pub(crate) const APPEND: &str = "exec 3<>\"$1\" && [ -f /proc/self/fd/3 ] && \
printf '%s' \"$2\" | base64 -d >> /proc/self/fd/3";

/// Checks the size, runs the SQL file into the database and removes the
/// file, also when psql failed. Query results go to `/dev/null`: a seed or
/// a plain dump selects (`lo_create` and `lowrite` for every large object)
/// and the snapshot needs none of it. `$1`: the file; `$2`: its expected
/// size; `$3`: the database.
pub(crate) const RESTORE_SQL: &str = concat!(
    size_check!(),
    quiet!(),
    restore_start!(),
    "psql -X -q -v ON_ERROR_STOP=1 --dbname=\"$3\" --file=\"$1\"",
    restore_end!()
);

/// The same for a custom-format archive: pg_restore without the dump's
/// owners and grants, whose roles do not exist in the replica.
pub(crate) const RESTORE_DUMP: &str = concat!(
    size_check!(),
    quiet!(),
    restore_start!(),
    "pg_restore --exit-on-error --no-owner --no-privileges --dbname=\"$3\" \"$1\"",
    restore_end!()
);

/// A registered custom-format dump (ADR-056, D4): the size check, the
/// digest check, then pg_restore as for `dump:`. `$1`: the file; `$2`:
/// its registered size; `$3`: the database; `$4`: its registered SHA-256.
pub(crate) const RESTORE_REGISTERED: &str = concat!(
    size_check!(),
    digest_check!(),
    quiet!(),
    restore_start!(),
    "pg_restore --exit-on-error --no-owner --no-privileges --dbname=\"$3\" \"$1\"",
    restore_end!()
);

/// A registered directory-format dump packed as a tar file (ADR-056, D1
/// and D4): the two checks, then the tar is extracted into `$1.d`
/// (`-o`: the files get the extracting user as owner, in GNU tar and in
/// busybox) and removed, then pg_restore reads the directory. `$1` and
/// `$1.d` are removed on every path. Arguments as for
/// [`RESTORE_REGISTERED`].
pub(crate) const RESTORE_REGISTERED_DIRECTORY: &str = concat!(
    size_check!(),
    digest_check!(),
    "mkdir \"$1.d\" && tar -x -o -f \"$1\" -C \"$1.d\"; t=$?; rm -f \"$1\"; ",
    "[ \"$t\" -eq 0 ] || { rm -rf \"$1.d\"; echo \"boneli-data: $1 did not extract (tar exit $t)\" >&2; exit 1; }; ",
    quiet!(),
    restore_start!(),
    "pg_restore --exit-on-error --no-owner --no-privileges --dbname=\"$3\" --format=directory \"$1.d\"",
    restore_end!("rm -rf \"$1\" \"$1.d\"")
);

/// Removes a file and the directory a registered directory dump extracts
/// to, best effort after a failure. `$1`: the file.
pub(crate) const REMOVE: &str = "rm -rf \"$1\" \"$1.d\"";

/// Every script the adapter runs.
pub(crate) const SCRIPTS: [&str; 8] = [
    PSQL,
    PREPARE,
    APPEND,
    RESTORE_SQL,
    RESTORE_DUMP,
    RESTORE_REGISTERED,
    RESTORE_REGISTERED_DIRECTORY,
    REMOVE,
];

/// The standard base64 alphabet (RFC 4648, §4).
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The padded standard base64 encoding of `bytes` (RFC 4648, §4).
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let b = [
            group[0],
            group.get(1).copied().unwrap_or(0),
            group.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let sextet = |shift: u32| char::from(ALPHABET[((n >> shift) & 63) as usize]);
        out.push(sextet(18));
        out.push(sextet(12));
        out.push(if group.len() > 1 { sextet(6) } else { '=' });
        out.push(if group.len() > 2 { sextet(0) } else { '=' });
    }
    out
}

/// The chunks of a seed file, in order; none for an empty file.
pub(crate) fn chunks(bytes: &[u8]) -> std::slice::Chunks<'_, u8> {
    bytes.chunks(CHUNK_BYTES)
}

/// The path of a seed file in the database container, named after the
/// snapshot's database.
pub(crate) fn file_for(database: &str) -> String {
    format!("{DIRECTORY}/{database}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use boneli_sigstore::base64::decode;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    /// A stand-in for psql and pg_restore: records `PGOPTIONS`, prints
    /// 2 MiB of results and 2 MiB of warnings, then the error it stops at,
    /// records how many bytes the seed directory `STUB_SEEDS` holds then,
    /// and exits with `STUB_EXIT`, or kills itself for `kill`. For
    /// `quiet` it prints nothing and exits with 0.
    const STUB: &str = "#!/bin/sh
printf '%s\\n' \"$PGOPTIONS\" > \"$STUB_OUT\"
[ \"$STUB_EXIT\" = quiet ] && exit 0
line=$(printf '%0100d' 0)
yes \"$line\" | head -c 2097152
yes \"WARNING:  $line\" | head -c 2097152 >&2
echo 'ERROR:  the last error' >&2
cat \"$STUB_SEEDS\"/* 2>/dev/null | wc -c > \"$STUB_SIZE\"
[ -n \"$STUB_LIST\" ] && { for a; do last=$a; done; ls \"$last\" > \"$STUB_LIST\" 2>&1; }
[ \"$STUB_EXIT\" = kill ] && kill -9 $$
exit \"$STUB_EXIT\"
";

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!(
            "boneli-data-postgres-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).expect("scratch dir");
        std::fs::create_dir_all(dir.join("seeds")).expect("seed dir");
        // Written by a child, so this process never holds a write
        // descriptor that a process another test forks could inherit
        // and make the exec fail with ETXTBSY.
        for program in ["psql", "pg_restore"] {
            let status = Command::new("/bin/sh")
                .args([
                    "-c",
                    "printf '%s' \"$2\" > \"$1\" && chmod 755 \"$1\"",
                    "sh",
                ])
                .arg(dir.join("bin").join(program))
                .arg(STUB)
                .status()
                .expect("write the stub");
            assert!(status.success(), "writing the {program} stub: {status}");
        }
        Scratch(dir)
    }

    /// Runs `script` as the adapter does, with the stubs first on `PATH`.
    fn script(
        dir: &Path,
        script: &str,
        args: &[&str],
        options: Option<&str>,
        exit: &str,
    ) -> std::process::Output {
        let path = format!(
            "{}:{}",
            dir.join("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg(script)
            .arg(NAME)
            .args(args)
            .env("PATH", path)
            .env("STUB_OUT", dir.join("options"))
            .env("STUB_EXIT", exit)
            .env("STUB_SEEDS", dir.join("seeds"))
            .env("STUB_SIZE", dir.join("size"))
            .env("STUB_LIST", dir.join("list"))
            .env_remove("PGOPTIONS");
        if let Some(options) = options {
            command.env("PGOPTIONS", options);
        }
        command.output().expect("sh runs")
    }

    /// The seed file's writes decide on the descriptor of their one open
    /// (ADR-087, D6; review run 3 of #317, finding 4), on a real shell: a
    /// FIFO at the file fails [`PREPARE`] and [`APPEND`] at once, with no
    /// reader on it (an open for writing alone would wait for one until
    /// the wall limit) and the FIFO left as it was; on a regular file
    /// [`PREPARE`] empties it in place and [`APPEND`] appends. `timeout`
    /// ends a script that waits with 124. [`PREPARE`]'s directory is the
    /// scratch one here.
    #[test]
    fn seed_writes_refuse_a_fifo_at_once() {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let s = scratch("fifo");
        let dir = s.0.join("seeds");
        let dir_text = dir.to_str().expect("UTF-8 scratch path");
        assert!(PREPARE.contains("mkdir -p /tmp/boneli-data "), "{PREPARE}");
        let prepare = PREPARE.replacen("/tmp/boneli-data", dir_text, 1);
        let run = |script: &str, args: &[&str]| {
            Command::new("/usr/bin/timeout")
                .args(["10", "sh", "-c", script, NAME])
                .args(args)
                .output()
                .expect("timeout and sh run")
        };
        let fifo = dir.join("k_s1");
        let made = Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo runs");
        assert!(made.success());
        let fifo_text = fifo.to_str().expect("UTF-8 scratch path");
        for (script, args) in [
            (prepare.as_str(), vec![fifo_text]),
            (APPEND, vec![fifo_text, "eA=="]),
        ] {
            let out = run(script, &args);
            assert!(
                !matches!(out.status.code(), Some(0 | 124) | None),
                "{script}: {out:?}"
            );
            let meta = std::fs::symlink_metadata(&fifo).expect("the FIFO stays");
            assert!(meta.file_type().is_fifo(), "{script}");
        }
        let file = dir.join("k_s2");
        std::fs::write(&file, b"old").expect("seed");
        let inode = std::fs::metadata(&file).expect("seed").ino();
        let file_text = file.to_str().expect("UTF-8 scratch path");
        let out = run(&prepare, &[file_text]);
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        assert_eq!(std::fs::read(&file).expect("read"), b"");
        for chunk in ["eA==", "eQ=="] {
            let out = run(APPEND, &[file_text, chunk]);
            assert_eq!(out.status.code(), Some(0), "{out:?}");
        }
        assert_eq!(std::fs::read(&file).expect("read"), b"xy");
        assert_eq!(std::fs::metadata(&file).expect("seed").ino(), inode);
    }

    /// After their one open the seed writes use only its descriptor,
    /// never the path again (review run 3 of #317, finding 4), on a real
    /// shell: each runs with a seam after its `exec 3<>` that moves the
    /// file away and puts a decoy at the path, as a container process
    /// could between the open and the write. [`PREPARE`] empties the
    /// opened file and [`APPEND`] appends to it; the decoy stays as it
    /// was. The seam is the test's copy of the script; the production text
    /// is unchanged.
    #[test]
    fn seed_writes_ignore_a_swap_after_the_open() {
        let s = scratch("swap");
        let dir = s.0.join("seeds");
        let dir_text = dir.to_str().expect("UTF-8 scratch path");
        let file = dir.join("k_s1");
        let moved = dir.join("k_s1.old");
        let file_text = file.to_str().expect("UTF-8 scratch path");
        let open = "exec 3<>\"$1\" && ";
        let seam = "/usr/bin/mv -- \"$1\" \"$1.old\" && printf decoy > \"$1\" && ";
        let prepare = PREPARE.replacen("/tmp/boneli-data", dir_text, 1);
        for (script, args, left) in [
            (prepare.as_str(), vec![file_text], &b""[..]),
            (APPEND, vec![file_text, "eA=="], &b"base\nx"[..]),
        ] {
            assert_eq!(script.matches(open).count(), 1, "{script}");
            let swapped = script.replacen(open, &format!("{open}{seam}"), 1);
            let _ = std::fs::remove_file(&moved);
            std::fs::write(&file, b"base\n").expect("the file");
            let out = Command::new("/usr/bin/timeout")
                .args(["10", "sh", "-c", &swapped, NAME])
                .args(&args)
                .output()
                .expect("timeout and sh run");
            assert_eq!(out.status.code(), Some(0), "{script}: {out:?}");
            assert_eq!(std::fs::read(&moved).expect("moved"), left, "{script}");
            assert_eq!(std::fs::read(&file).expect("decoy"), b"decoy", "{script}");
        }
    }

    /// A restore's error output goes through a 64 KiB tail, not a file
    /// (#191, case 3): while the restore runs, the seed directory holds
    /// the 10-byte seed and nothing that grows with the 2 MiB of
    /// warnings; the script exits with the restore's own status (0, 1, 3
    /// and a SIGKILL, 128 + 9), and a restore that prints nothing gives
    /// no error output.
    #[test]
    fn restores_keep_their_output_small() {
        let s = scratch("restore");
        let file = s.0.join("seeds").join("k_s1");
        let file_text = file.to_str().expect("UTF-8 scratch path");
        for restore in [RESTORE_SQL, RESTORE_DUMP] {
            for (exit, code, options) in [
                ("0", 0, None),
                ("1", 1, None),
                ("3", 3, Some("-c work_mem=1MB")),
                ("kill", 137, None),
            ] {
                std::fs::write(&file, b"SELECT 1;\n").expect("seed");
                let _ = std::fs::remove_file(s.0.join("size"));
                let out = script(&s.0, restore, &[file_text, "10", "k_s1"], options, exit);
                assert_eq!(out.status.code(), Some(code), "{exit}: {out:?}");
                assert!(out.stdout.is_empty(), "results reached stdout");
                assert!(out.stderr.len() <= 65_536, "{} bytes", out.stderr.len());
                // dash reports a killed child on the shell's error output
                // (`Killed`); bash does not. The report goes through the
                // tail as well, so the bound above still holds.
                let err = out
                    .stderr
                    .strip_suffix(b"Killed\n")
                    .filter(|_| exit == "kill")
                    .unwrap_or(&out.stderr);
                assert!(
                    err.ends_with(b"ERROR:  the last error\n"),
                    "{exit}: the tail lost the error: {out:?}"
                );
                let held = std::fs::read_to_string(s.0.join("size")).expect("size");
                assert_eq!(held.trim(), "10", "{exit}: the seed directory grew");
                let left: Vec<_> = std::fs::read_dir(s.0.join("seeds"))
                    .expect("seed dir")
                    .collect();
                assert!(left.is_empty(), "{exit}: files stayed: {left:?}");
                let seen = std::fs::read_to_string(s.0.join("options")).expect("options");
                let want = match options {
                    Some(o) => format!("{o} -c client_min_messages=warning\n"),
                    None => String::from("-c client_min_messages=warning\n"),
                };
                assert_eq!(seen, want);
            }
            std::fs::write(&file, b"SELECT 1;\n").expect("seed");
            let out = script(&s.0, restore, &[file_text, "10", "k_s1"], None, "quiet");
            assert_eq!(out.status.code(), Some(0), "{out:?}");
            assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
            assert!(!file.exists(), "the seed file stayed");
        }
    }

    /// No script names an error file: nothing in the pod grows with a
    /// seed's error output (#191, case 3).
    #[test]
    fn scripts_hold_no_error_file() {
        for script in SCRIPTS {
            assert!(!script.contains(".err"), "{script}");
        }
    }

    #[test]
    fn a_lost_chunk_stops_before_the_restore() {
        let s = scratch("size");
        let file = s.0.join("k_s1");
        std::fs::write(&file, b"SELECT 1;\n").expect("seed");
        let out = script(
            &s.0,
            RESTORE_SQL,
            &[file.to_str().expect("UTF-8"), "11", "k_s1"],
            None,
            "0",
        );
        assert_eq!(out.status.code(), Some(1));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("holds 10 bytes, expected 11"),
            "{out:?}"
        );
        assert!(!file.exists());
        assert!(!s.0.join("options").exists(), "the restore ran");
    }

    /// The SHA-256 of `bytes`, as `sha256sum` prints it.
    fn hex_digest(bytes: &[u8]) -> String {
        boneli_https::Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// A registered dump whose bytes differ from the registration (#182
    /// plan): exit 1, the file removed, pg_restore never ran; the right
    /// digest restores.
    #[test]
    fn digest_mismatch_stops_before_the_restore() {
        let s = scratch("digest");
        let file = s.0.join("seeds").join("k_s1");
        let file_text = file.to_str().expect("UTF-8");
        let bytes = b"PGDMP fake archive\n";
        let right = hex_digest(bytes);
        let mut wrong = right.clone().into_bytes();
        wrong[63] = if wrong[63] == b'0' { b'1' } else { b'0' };
        let wrong = String::from_utf8(wrong).expect("hex");
        for restore in [RESTORE_REGISTERED, RESTORE_REGISTERED_DIRECTORY] {
            std::fs::write(&file, bytes).expect("dump");
            let _ = std::fs::remove_file(s.0.join("options"));
            let size = bytes.len().to_string();
            let out = script(
                &s.0,
                restore,
                &[file_text, &size, "k_s1", &wrong],
                None,
                "0",
            );
            assert_eq!(out.status.code(), Some(1), "{out:?}");
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(
                err.contains(&format!("has SHA-256 {right}, expected {wrong}")),
                "{err}"
            );
            assert!(!file.exists(), "the dump stayed");
            assert!(!s.0.join("options").exists(), "pg_restore ran");
        }
        std::fs::write(&file, bytes).expect("dump");
        let size = bytes.len().to_string();
        let out = script(
            &s.0,
            RESTORE_REGISTERED,
            &[file_text, &size, "k_s1", &right],
            None,
            "quiet",
        );
        assert_eq!(out.status.code(), Some(0), "{out:?}");
        assert!(s.0.join("options").exists(), "pg_restore did not run");
        assert!(!file.exists(), "the dump stayed");
    }

    /// A directory dump packed as tar (#182 plan): a corrupt tar fails
    /// before pg_restore, a failing pg_restore reports its last error
    /// through the 64 KiB tail, and a success restores the extracted
    /// directory; `$1` and `$1.d` are gone on every path.
    #[test]
    fn directory_restore_extracts_and_cleans_up() {
        let s = scratch("directory");
        let file = s.0.join("seeds").join("k_s1");
        let file_text = file.to_str().expect("UTF-8");
        let extracted = s.0.join("seeds").join("k_s1.d");
        // A directory dump: toc.dat and one data file, packed as the
        // operator guide says.
        let source = s.0.join("dumpdir");
        std::fs::create_dir_all(&source).expect("dump dir");
        std::fs::write(source.join("toc.dat"), b"PGDMP toc").expect("toc");
        std::fs::write(source.join("3001.dat.gz"), b"rows").expect("data");
        let tar = s.0.join("dump.tar");
        let status = Command::new("tar")
            .arg("-cf")
            .arg(&tar)
            .arg("-C")
            .arg(&source)
            .arg(".")
            .status()
            .expect("tar runs");
        assert!(status.success());
        let packed = std::fs::read(&tar).expect("tar");
        let corrupt = vec![b'x'; 2048];
        for (what, bytes, exit, code) in [
            ("corrupt", &corrupt, "0", 1),
            ("pg_restore fails", &packed, "1", 1),
            ("success", &packed, "0", 0),
        ] {
            std::fs::write(&file, bytes).expect("dump");
            for f in ["options", "list"] {
                let _ = std::fs::remove_file(s.0.join(f));
            }
            let size = bytes.len().to_string();
            let digest = hex_digest(bytes);
            let out = script(
                &s.0,
                RESTORE_REGISTERED_DIRECTORY,
                &[file_text, &size, "k_s1", &digest],
                None,
                exit,
            );
            assert_eq!(out.status.code(), Some(code), "{what}: {out:?}");
            assert!(!file.exists(), "{what}: the tar stayed");
            assert!(!extracted.exists(), "{what}: the directory stayed");
            assert!(
                out.stderr.len() <= 65_536,
                "{what}: {} bytes",
                out.stderr.len()
            );
            match what {
                "corrupt" => {
                    assert!(!s.0.join("options").exists(), "pg_restore ran");
                    assert!(
                        String::from_utf8_lossy(&out.stderr).contains("did not extract"),
                        "{out:?}"
                    );
                }
                _ => {
                    let listed = std::fs::read_to_string(s.0.join("list")).expect("list");
                    assert_eq!(listed, "3001.dat.gz\ntoc.dat\n", "{what}");
                    assert!(
                        out.stderr.ends_with(b"ERROR:  the last error\n"),
                        "{what}: the tail lost the error"
                    );
                }
            }
        }
    }

    /// `REMOVE`, the cleanup after a failed load, clears a directory
    /// dump's extraction `$1.d` too, in a real shell: with the tar still
    /// there and with only the extraction left (a kill during pg_restore,
    /// after the script removed the tar), nested files included.
    #[test]
    fn remove_clears_the_extraction() {
        let s = scratch("remove");
        let file = s.0.join("seeds").join("k_s1");
        let file_text = file.to_str().expect("UTF-8");
        let extracted = s.0.join("seeds").join("k_s1.d");
        for with_tar in [true, false] {
            std::fs::create_dir_all(extracted.join("sub")).expect("extraction");
            std::fs::write(extracted.join("toc.dat"), b"PGDMP toc").expect("toc");
            std::fs::write(extracted.join("sub").join("3001.dat.gz"), b"rows").expect("data");
            if with_tar {
                std::fs::write(&file, b"tar bytes").expect("tar");
            }
            let out = script(&s.0, REMOVE, &[file_text], None, "0");
            assert_eq!(out.status.code(), Some(0), "{with_tar}: {out:?}");
            assert!(!file.exists(), "{with_tar}: the tar stayed");
            assert!(!extracted.exists(), "{with_tar}: the extraction stayed");
        }
        let left: Vec<_> = std::fs::read_dir(s.0.join("seeds"))
            .expect("seed dir")
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[test]
    fn psql_sessions_keep_notices_off() {
        let s = scratch("psql");
        let out = script(&s.0, PSQL, &["--dbname=postgres"], Some("-c a=b"), "0");
        assert_eq!(out.status.code(), Some(0));
        // psql's results are the adapter's to read (the version).
        assert_eq!(out.stdout.len(), 2_097_152);
        let seen = std::fs::read_to_string(s.0.join("options")).expect("options");
        assert_eq!(seen, "-c a=b -c client_min_messages=warning\n");
    }

    #[test]
    fn base64_known_answers() {
        for (input, output) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(input.as_bytes()), output, "{input:?}");
        }
    }

    #[test]
    fn base64_round_trip_all_bytes() {
        let all: Vec<u8> = (0..=255).collect();
        let mut cases = vec![all, vec![0; 1000], vec![0xff; 7]];
        for n in 0..8 {
            cases.push((0..n).map(|k| (k * 37 + 1) as u8).collect());
        }
        for case in cases {
            let encoded = encode(&case);
            assert_eq!(decode(encoded.as_bytes()), Some(case.clone()), "{encoded}");
        }
    }

    #[test]
    fn chunks_at_the_argument_limit() {
        assert_eq!(encode(&vec![7; CHUNK_BYTES]).len(), 131_068);
        assert_eq!(encode(&vec![7; 98_304]).len(), 131_072);
        for (len, count) in [
            (0, 0),
            (1, 1),
            (98_300, 1),
            (98_301, 1),
            (98_302, 2),
            (196_602, 2),
            (196_603, 3),
        ] {
            let bytes = vec![b'x'; len];
            let parts: Vec<&[u8]> = chunks(&bytes).collect();
            assert_eq!(parts.len(), count, "{len}");
            for (k, part) in parts.iter().enumerate() {
                if k + 1 < parts.len() {
                    assert_eq!(part.len(), CHUNK_BYTES);
                }
                // The argument with its NUL fits MAX_ARG_STRLEN.
                assert!(encode(part).len() < 131_072, "{len} {k}");
            }
            // Chunk by chunk decodes to the whole.
            let joined: Vec<u8> = parts
                .iter()
                .flat_map(|p| decode(encode(p).as_bytes()).expect("decodes"))
                .collect();
            assert_eq!(joined, bytes);
        }
    }
}

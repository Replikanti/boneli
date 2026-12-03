//! Getting a seed file into the database container (ADR-048, D3): the
//! `Sandbox` port gives an exec no input (its stdin is an ended pipe) and
//! only the first container has the workspace (ADR-042, D2 and D4), so the
//! adapter reads the file on the host with `copy_out` and writes it into
//! the container's `/tmp` as base64 chunks, one exec argument each.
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

/// See [`restore_start`].
macro_rules! restore_end {
    () => {
        concat!(
            " 2>&1 >/dev/null 3>&-; echo \"$?\" >&3; } 2>&1 | tail -c 65536 >&2 3>&-; } 3>&1 ); ",
            "rm -f \"$1\"; exit \"$s\""
        )
    };
}

/// psql with every argument from the adapter: `-X` skips any `.psqlrc` an
/// agent planted, `ON_ERROR_STOP` makes an error the exit status, `-A -t`
/// prints a value as it is. Arguments: `--dbname=<name>`, then `-c` and one
/// statement per pair, run in one session.
pub(crate) const PSQL: &str = concat!(quiet!(), "exec psql -X -q -A -t -v ON_ERROR_STOP=1 \"$@\"");

/// Makes the directory and an empty file. `$1`: the file.
pub(crate) const PREPARE: &str = "umask 077 && mkdir -p /tmp/boneli-data && : > \"$1\"";

/// Appends one chunk. `$1`: the file; `$2`: the chunk in base64.
pub(crate) const APPEND: &str = "printf '%s' \"$2\" | base64 -d >> \"$1\"";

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

/// Removes a file, best effort after a failure. `$1`: the file.
pub(crate) const REMOVE: &str = "rm -f \"$1\"";

/// Every script the adapter runs.
pub(crate) const SCRIPTS: [&str; 6] = [PSQL, PREPARE, APPEND, RESTORE_SQL, RESTORE_DUMP, REMOVE];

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
            .env_remove("PGOPTIONS");
        if let Some(options) = options {
            command.env("PGOPTIONS", options);
        }
        command.output().expect("sh runs")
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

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

/// psql with every argument from the adapter: `-X` skips any `.psqlrc` an
/// agent planted, `ON_ERROR_STOP` makes an error the exit status, `-A -t`
/// prints a value as it is. Arguments: `--dbname=<name>`, then `-c` and one
/// statement per pair.
pub(crate) const PSQL: &str = "exec psql -X -q -A -t -v ON_ERROR_STOP=1 \"$@\"";

/// Makes the directory and an empty file. `$1`: the file.
pub(crate) const PREPARE: &str = "umask 077 && mkdir -p /tmp/boneli-data && : > \"$1\"";

/// Appends one chunk. `$1`: the file; `$2`: the chunk in base64.
pub(crate) const APPEND: &str = "printf '%s' \"$2\" | base64 -d >> \"$1\"";

/// Checks the size, runs the SQL file into the database and removes the
/// file, also when psql failed; a size that differs (a lost chunk) removes
/// the file and fails before psql. busybox's `wc -c` pads its count with
/// blanks, so the count is read through `$(( ))`. `$1`: the file; `$2`: its expected size;
/// `$3`: the database.
pub(crate) const RESTORE_SQL: &str = concat!(
    "size=$(wc -c < \"$1\") && [ \"$(($size))\" -eq \"$2\" ] || ",
    "{ rm -f \"$1\"; echo \"boneli-data: $1 holds ${size:-no} bytes, expected $2\" >&2; exit 1; }; ",
    "psql -X -q -v ON_ERROR_STOP=1 --dbname=\"$3\" --file=\"$1\"; s=$?; rm -f \"$1\"; exit \"$s\""
);

/// The same for a custom-format archive: pg_restore without the dump's
/// owners and grants, whose roles do not exist in the replica.
pub(crate) const RESTORE_DUMP: &str = concat!(
    "size=$(wc -c < \"$1\") && [ \"$(($size))\" -eq \"$2\" ] || ",
    "{ rm -f \"$1\"; echo \"boneli-data: $1 holds ${size:-no} bytes, expected $2\" >&2; exit 1; }; ",
    "pg_restore --exit-on-error --no-owner --no-privileges --dbname=\"$3\" \"$1\"; ",
    "s=$?; rm -f \"$1\"; exit \"$s\""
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

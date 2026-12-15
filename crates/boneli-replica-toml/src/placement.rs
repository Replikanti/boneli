//! Writing an operator artifact into the Prepare pod (#243, ADR-070, D4):
//! the `Sandbox` port gives an exec no input (its stdin is the container's
//! `/dev/null`, ADR-060), so the bytes the runner fetched and checked go in
//! as base64 chunks, one exec argument each, through two fixed shell lines
//! that take only positional arguments, as ADR-048's seed transport does.
//! The pod adapter then reads the file back with `cat` and checks its
//! length and SHA-256 again on the runner.
//!
//! The adapters share no code (ADR-001), so the encoder and its known
//! answers are copied from `boneli-data-postgres`'s transport.
//!
//! An append holds up to [`PEAK_TASKS`] tasks of the Prepare pod at once,
//! one more than the loader's minimum for a one-container pod
//! (containers + 3, ADR-050), so a configuration with artifacts needs
//! that many `processes` (ADR-070, D5).

/// The raw bytes of one chunk. Linux caps one exec argument at 32 pages,
/// 131,072 bytes with its NUL (`MAX_ARG_STRLEN`), and 4 KiB pages give the
/// lowest such cap on every target. Base64 of `k` bytes is `4·⌈k/3⌉`
/// characters, and `4·⌈k/3⌉ ≤ 131,071` gives `k ≤ 98,301` (32,767 × 3),
/// which encodes to 131,068 characters (ADR-048, D3). A multiple of 3, so
/// only the last chunk carries padding and the chunks decode one by one.
pub(crate) const CHUNK_BYTES: usize = 98_301;

/// The shell both lines run in.
pub(crate) const SHELL: &str = "/bin/sh";

/// `$0` of both lines.
pub(crate) const NAME: &str = "boneli-artifact";

/// Makes the destination's directory and the empty file. With noclobber
/// (`set -C`) a file already there fails the line, so the placement never
/// writes into what it did not create. `$1`: the destination.
pub(crate) const PLACE_START: &str =
    "umask 022 && /bin/mkdir -p -- \"${1%/*}\" && set -C && : > \"$1\"";

/// Appends one chunk. `$1`: the destination; `$2`: the chunk in base64.
/// `base64` is looked up in two fixed directories, never through the
/// image's or the configuration's `PATH`: GNU coreutils has it in
/// `/usr/bin`, BusyBox in `/bin` (Alpine, whose `/usr` is not merged;
/// ADR-080, D3).
pub(crate) const PLACE_APPEND: &str =
    "PATH=/usr/bin:/bin; printf '%s' \"$2\" | base64 -d >> \"$1\"";

/// The tasks of the Prepare pod while an append runs, at most: the anchor
/// of its one container; the exec's first stage, which the runner reaps
/// only after the second stage was let go (ADR-042 D3), so it is still
/// charged to the pod while the line starts (ADR-050); and the line's own
/// three, `sh`, the subshell that runs `printf` and `base64`, since a
/// shell forks both sides of a pipeline. ADR-070, D5 has the measured
/// peak.
pub(crate) const PEAK_TASKS: u32 = 5;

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

/// The chunks of an artifact, in order.
pub(crate) fn chunks(bytes: &[u8]) -> std::slice::Chunks<'_, u8> {
    bytes.chunks(CHUNK_BYTES)
}

/// The decoding of [`encode`], for the fake pod and the tests: `None` for
/// anything that is not padded standard base64.
#[cfg(test)]
pub(crate) fn decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let value = |c: u8| ALPHABET.iter().position(|a| *a == c).map(|v| v as u32);
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (k, group) in bytes.chunks(4).enumerate() {
        let last = k + 1 == bytes.len() / 4;
        let pad = group.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for c in &group[..4 - pad] {
            n = (n << 6) | value(*c)?;
        }
        n <<= 6 * pad as u32;
        let three = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        out.extend_from_slice(&three[..3 - pad]);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;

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
            assert_eq!(decode(output), Some(input.as_bytes().to_vec()));
        }
        for bad in ["Zg=", "Z===", "Zg==Zg==", "Z!==", "Zm9v\n"] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
    }

    /// The chunk sizes at the argument limit, and the chunks decode one by
    /// one to the whole, at its head and its tail.
    #[test]
    fn placement_chunks() {
        assert_eq!(encode(&vec![7; CHUNK_BYTES]).len(), 131_068);
        assert_eq!(encode(&vec![7; 98_304]).len(), 131_072);
        for (len, count) in [
            (1, 1),
            (98_300, 1),
            (98_301, 1),
            (98_302, 2),
            (196_602, 2),
            (196_603, 3),
            (200_000, 3),
        ] {
            let bytes: Vec<u8> = (0..len).map(|k| (k * 31 + 7) as u8).collect();
            let parts: Vec<&[u8]> = chunks(&bytes).collect();
            assert_eq!(parts.len(), count, "{len}");
            for (k, part) in parts.iter().enumerate() {
                if k + 1 < parts.len() {
                    assert_eq!(part.len(), CHUNK_BYTES);
                }
                // The argument with its NUL fits MAX_ARG_STRLEN.
                assert!(encode(part).len() < 131_072, "{len} {k}");
            }
            let joined: Vec<u8> = parts
                .iter()
                .flat_map(|p| decode(&encode(p)).expect("decodes"))
                .collect();
            assert_eq!(joined.len(), len);
            assert_eq!(joined.first(), bytes.first());
            assert_eq!(joined.last(), bytes.last());
            assert_eq!(joined, bytes);
        }
        assert_eq!(chunks(&[]).count(), 0);
    }

    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn line(script: &str, args: &[&str]) -> std::process::Output {
        Command::new(SHELL)
            .arg("-c")
            .arg(script)
            .arg(NAME)
            .args(args)
            .env_clear()
            .output()
            .expect("sh runs")
    }

    /// The two lines on the host's own `/bin/sh` and `base64`: a
    /// destination holding `$`, a backtick, both quotes and `;` beneath a
    /// directory they create gets exactly the bytes, and a second start on
    /// the same path fails (noclobber) and leaves the file as it is.
    #[test]
    fn placement_scripts_on_a_real_shell() {
        let dir =
            std::env::temp_dir().join(format!("boneli-replica-placement-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        let scratch = Scratch(dir);
        let dest = scratch.0.join("new dir $HOME `x`").join("a\"b'c;d$(true)");
        let dest_text = dest.to_str().expect("UTF-8");
        let bytes: Vec<u8> = (0..200_000u32).map(|k| (k * 131 + 3) as u8).collect();
        let out = line(PLACE_START, &[dest_text]);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(std::fs::read(&dest).expect("the empty file"), b"");
        let mut appends = 0;
        for part in chunks(&bytes) {
            let out = line(PLACE_APPEND, &[dest_text, &encode(part)]);
            assert!(out.status.success(), "{out:?}");
            appends += 1;
        }
        assert_eq!(appends, 3);
        assert_eq!(std::fs::read(&dest).expect("the placed file"), bytes);
        let again = line(PLACE_START, &[dest_text]);
        assert!(!again.status.success(), "{again:?}");
        assert_eq!(std::fs::read(&dest).expect("still there"), bytes);
        // Nothing but the two names was created: no word of the path was
        // run or split.
        let names: Vec<_> = std::fs::read_dir(&scratch.0)
            .expect("list")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
    }

    /// The append finds `base64` in `/usr/bin` or `/bin`, whichever has it,
    /// and never through the `PATH` the exec came with: with the two
    /// directories replaced by scratch ones, it works with the tool in the
    /// second alone, as BusyBox installs it, and fails with it in neither,
    /// where a program named `base64` on the exec's own `PATH` stays unused.
    #[test]
    fn append_finds_base64_in_either_directory() {
        let dir =
            std::env::temp_dir().join(format!("boneli-replica-base64-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let scratch = Scratch(dir);
        let at = |name: &str| scratch.0.join(name).to_str().expect("UTF-8").to_owned();
        for name in ["usr-bin", "bin", "other"] {
            std::fs::create_dir_all(at(name)).expect("a directory");
        }
        let tool = ["/usr/bin/base64", "/bin/base64"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
            .expect("the host has base64");
        let fixed = "PATH=/usr/bin:/bin; ";
        assert!(PLACE_APPEND.starts_with(fixed), "{PLACE_APPEND}");
        let script = PLACE_APPEND.replacen(
            fixed,
            &format!("PATH='{}:{}'; ", at("usr-bin"), at("bin")),
            1,
        );
        let append = |dest: &str| {
            Command::new(SHELL)
                .args(["-c", &script, NAME, dest, &encode(b"some bytes")])
                .env_clear()
                .env("PATH", at("other"))
                .output()
                .expect("sh runs")
        };
        std::os::unix::fs::symlink(tool, at("other/base64")).expect("a link");
        let out = append(&at("none"));
        assert!(!out.status.success(), "{out:?}");
        for name in ["bin", "usr-bin"] {
            std::os::unix::fs::symlink(tool, at(&format!("{name}/base64"))).expect("a link");
            let out = append(&at(&format!("by-{name}")));
            assert!(out.status.success(), "{out:?}");
            let got = std::fs::read(at(&format!("by-{name}"))).expect("the file");
            assert_eq!(got, b"some bytes");
            std::fs::remove_file(at(&format!("{name}/base64"))).expect("remove");
        }
    }
}

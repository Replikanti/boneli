//! The credential and the redaction rule (ADR-053, D3).
//!
//! The subscription token exists in one place only: the variable
//! [`TOKEN_VARIABLE`] of the claude exec ([`access_environment`]). Every
//! byte the job hands back passes a [`Redactor`] first: the token becomes
//! `[credential]`, then each playbook text, longest first, becomes
//! `[playbook <id> <version>]`. Stream-json lines are redacted in their
//! decoded strings and keys ([`Redactor::redact_value`]), so a JSON escape
//! such as `\/` cannot hide the token from the rule; error output is plain
//! text and gets a byte replace before it is cut
//! ([`Redactor::stderr_detail`]).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use boneli_app::cap_detail;
use boneli_json::{Object, Value};

use crate::invocation::{Playbooks, playbook_marker};

/// The variable Claude Code reads a `claude setup-token` token from.
pub const TOKEN_VARIABLE: &str = "CLAUDE_CODE_OAUTH_TOKEN";

/// The shortest token accepted, in bytes. RFC 6749 §10.10 says a token
/// SHOULD be unguessable with a probability of at most 2^-160; at 6 bits
/// per `b64token` character that is ⌈160 / 6⌉ = 27 characters. Below it
/// the redaction rule would replace ordinary text.
pub const MIN_TOKEN_BYTES: usize = 27;

/// The longest token accepted, in bytes: an `Authorization: Bearer` line
/// must fit the common 8 KiB header limit.
pub const MAX_TOKEN_BYTES: usize = 8_192;

/// What replaces the token in everything the adapter stores or returns.
pub const CREDENTIAL_MARKER: &str = "[credential]";

/// A Claude subscription token from `claude setup-token`.
///
/// `Debug` prints `OauthToken(redacted)`; there is no `Display`, and no
/// error of this crate formats the value.
#[derive(Clone, PartialEq, Eq)]
pub struct OauthToken(String);

/// Why a token was refused. Positions only, never the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenProblem {
    /// Shorter than [`MIN_TOKEN_BYTES`].
    TooShort {
        /// Its length in bytes.
        length: usize,
    },
    /// Longer than [`MAX_TOKEN_BYTES`].
    TooLong {
        /// Its length in bytes.
        length: usize,
    },
    /// A byte outside the RFC 6750 `b64token` alphabet (ASCII letters,
    /// digits and `-._~+/`), or a `=` that is not part of the padding at
    /// the end.
    InvalidByte {
        /// Its byte offset.
        offset: usize,
    },
}

impl fmt::Display for TokenProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TokenProblem::TooShort { length } => write!(
                f,
                "the token is {length} bytes long, under the {MIN_TOKEN_BYTES} its entropy needs"
            ),
            TokenProblem::TooLong { length } => write!(
                f,
                "the token is {length} bytes long, over {MAX_TOKEN_BYTES}"
            ),
            TokenProblem::InvalidByte { offset } => write!(
                f,
                "the token has a byte outside the RFC 6750 b64token form at offset {offset}"
            ),
        }
    }
}

impl OauthToken {
    /// Accepts an RFC 6750 `b64token` of [`MIN_TOKEN_BYTES`] to
    /// [`MAX_TOKEN_BYTES`] bytes: one or more of ASCII letters, digits and
    /// `-._~+/`, then `=` only as padding at the end. Whitespace of any
    /// kind and every non-ASCII byte (look-alike letters included) are
    /// refused, so a token copied with a stray character never reaches the
    /// pod. Nothing is trimmed.
    pub fn new(token: String) -> Result<OauthToken, TokenProblem> {
        let length = token.len();
        if length < MIN_TOKEN_BYTES {
            return Err(TokenProblem::TooShort { length });
        }
        if length > MAX_TOKEN_BYTES {
            return Err(TokenProblem::TooLong { length });
        }
        let bytes = token.as_bytes();
        let body = bytes.iter().rposition(|&b| b != b'=').map_or(0, |i| i + 1);
        if body == 0 {
            return Err(TokenProblem::InvalidByte { offset: 0 });
        }
        if let Some(offset) = bytes[..body].iter().position(|&b| !is_token_byte(b)) {
            return Err(TokenProblem::InvalidByte { offset });
        }
        Ok(OauthToken(token))
    }

    /// The value, for the claude exec's environment and the redaction rule
    /// only.
    #[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for OauthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OauthToken(redacted)")
    }
}

/// A `b64token` character before the padding (RFC 6750, §2.1).
fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
}

/// How the agent signs in to Anthropic. Only the subscription today; #20
/// adds an API key held by the gateway, and [`access_environment`] is the
/// one place that changes with it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Access {
    /// A Claude subscription token from `claude setup-token`, valid for a
    /// year, in the claude exec's environment. The one documented secret
    /// in a sandbox (`docs/ARCHITECTURE.md`, "Isolation").
    Subscription(OauthToken),
}

/// The environment entries that sign the claude exec in: the only place
/// the credential goes.
#[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
pub(crate) fn access_environment(access: &Access) -> Vec<(String, String)> {
    match access {
        Access::Subscription(token) => {
            vec![(TOKEN_VARIABLE.to_owned(), token.expose().to_owned())]
        }
    }
}

/// The configured playbooks hold the credential: a playbook text could
/// carry it into the pod's files. Names the playbook, never the value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaybookHoldsToken {
    /// The playbook's id.
    pub id: String,
}

impl fmt::Display for PlaybookHoldsToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "playbook {} holds the credential", self.id)
    }
}

/// The redaction rule of one adapter: its token, then its playbook texts.
#[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
pub(crate) struct Redactor {
    token: String,
    /// Each playbook text with its marker, longest text first; ties by
    /// text, so the order does not depend on the configuration's order.
    playbooks: Vec<(String, String)>,
    /// Each playbook text as the serializer writes it inside a JSON
    /// string, quotes left off: the form in which a text occurs in a line
    /// written again.
    serialized: Vec<Vec<u8>>,
}

impl fmt::Debug for Redactor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Redactor")
            .field("playbooks", &self.playbooks.len())
            .finish_non_exhaustive()
    }
}

/// How many replacements one redaction made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
pub(crate) struct Redactions {
    /// Occurrences of the token.
    pub(crate) credential: usize,
    /// Values walked: every scalar, array, object and element once, keys
    /// not counted, as `boneli_json::Limits::max_values` counts them.
    pub(crate) values: usize,
}

impl Redactor {
    /// The rule for `access` and `playbooks`. A playbook text that holds
    /// the token is refused: it would carry the token into the pod's files,
    /// and its own marker would hide it in the transcript.
    #[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
    pub(crate) fn new(
        access: &Access,
        playbooks: &Playbooks,
    ) -> Result<Redactor, PlaybookHoldsToken> {
        let token = match access {
            Access::Subscription(token) => token.expose().to_owned(),
        };
        let mut texts = Vec::new();
        for playbook in playbooks.iter() {
            for text in [&playbook.system, &playbook.task] {
                if text.contains(&token) {
                    return Err(PlaybookHoldsToken {
                        id: playbook.id.clone(),
                    });
                }
                let marker = playbook_marker(&playbook.id, &playbook.version);
                texts.push((text.clone(), marker));
            }
        }
        texts.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        texts.dedup_by(|a, b| a.0 == b.0);
        let serialized = texts
            .iter()
            .map(|(text, _)| serialized_text(text))
            .collect();
        Ok(Redactor {
            token,
            playbooks: texts,
            serialized,
        })
    }

    /// Whether a serialized line holds any playbook text, in the form the
    /// serializer gives a string's contents. Escaping goes character by
    /// character, so a text inside any string or key of the line occurs
    /// in this form.
    #[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
    pub(crate) fn contains_playbook_text(&self, serialized_line: &[u8]) -> bool {
        self.serialized
            .iter()
            .any(|text| contains(serialized_line, text))
    }

    /// Whether `bytes` hold the token as it is. A scan of raw bytes, for
    /// error output, workspace files and names, and returned values.
    #[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
    pub(crate) fn contains_token(&self, bytes: &[u8]) -> bool {
        contains(bytes, self.token.as_bytes())
    }

    /// `text` with the token and then every playbook text replaced.
    #[cfg(test)]
    pub(crate) fn redact_text(&self, text: &str) -> String {
        self.redact_counting(text).0
    }

    /// `text` redacted, and how often the token occurred in it.
    #[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
    fn redact_counting(&self, text: &str) -> (String, usize) {
        let credential = text.matches(self.token.as_str()).count();
        let mut out = if credential > 0 {
            text.replace(self.token.as_str(), CREDENTIAL_MARKER)
        } else {
            text.to_owned()
        };
        for (playbook, marker) in &self.playbooks {
            if out.contains(playbook.as_str()) {
                out = out.replace(playbook.as_str(), marker);
            }
        }
        (out, credential)
    }

    /// `bytes` with the token and then every playbook text replaced, byte
    /// for byte: error output need not be UTF-8.
    #[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
    pub(crate) fn redact_bytes(&self, bytes: &[u8]) -> Vec<u8> {
        let mut out = replace_bytes(bytes, self.token.as_bytes(), CREDENTIAL_MARKER.as_bytes());
        for (playbook, marker) in &self.playbooks {
            out = replace_bytes(&out, playbook.as_bytes(), marker.as_bytes());
        }
        out
    }

    /// Error output as a failure detail: redacted first, then decoded
    /// lossily and cut by [`cap_detail`], so a cut can never leave a prefix
    /// of the token behind.
    #[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
    pub(crate) fn stderr_detail(&self, stderr: &[u8]) -> String {
        cap_detail(String::from_utf8_lossy(&self.redact_bytes(stderr)).into_owned())
    }

    /// Redacts every string and every key of `value` in place. A key that
    /// redaction makes equal to an earlier key of its object gets ` #<n>`
    /// appended, the smallest `n` that makes it unique, so no member is
    /// lost and the object stays valid JSON.
    #[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
    pub(crate) fn redact_value(&self, value: &mut Value) -> Redactions {
        let mut counts = Redactions::default();
        self.walk(value, &mut counts);
        counts
    }

    /// Recurses at most as deep as the parser allowed, `MAX_DEPTH` (512),
    /// which keeps it inside the stack (ADR-008, D6).
    #[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
    fn walk(&self, value: &mut Value, counts: &mut Redactions) {
        counts.values += 1;
        match value {
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
            Value::String(text) => {
                let (redacted, credential) = self.redact_counting(text);
                counts.credential += credential;
                *text = redacted;
            }
            Value::Array(items) => {
                for item in items {
                    self.walk(item, counts);
                }
            }
            Value::Object(object) => {
                let members = std::mem::take(object);
                let mut keys_changed = false;
                let mut redacted: Vec<(String, Value)> = Vec::with_capacity(members.len());
                for (key, mut item) in members {
                    let (new_key, credential) = self.redact_counting(&key);
                    counts.credential += credential;
                    keys_changed |= new_key != key;
                    self.walk(&mut item, counts);
                    redacted.push((new_key, item));
                }
                *object = if keys_changed {
                    unique_keys(redacted)
                } else {
                    redacted.into_iter().collect()
                };
            }
        }
    }
}

/// An object of `members` in their order, with a key that repeats an
/// earlier one suffixed ` #<n>`, the smallest `n` from 2 on that no member
/// holds. O(m log m) for m members: the next suffix to try is kept per
/// key, so a probe that fails hits a key an original member holds, and
/// each original key fails one probe at most (a ` #<digits>` suffix parses
/// off the end in one way only). At most 2m probes.
#[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
fn unique_keys(members: Vec<(String, Value)>) -> Object {
    let mut taken: BTreeSet<String> = members.iter().map(|(k, _)| k.clone()).collect();
    let mut emitted: BTreeSet<String> = BTreeSet::new();
    let mut next: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = Vec::with_capacity(members.len());
    for (key, item) in members {
        if emitted.insert(key.clone()) {
            out.push((key, item));
            continue;
        }
        let n = next.entry(key.clone()).or_insert(2);
        let unique = loop {
            let candidate = format!("{key} #{n}");
            *n += 1;
            #[cfg(test)]
            tests::SUFFIX_PROBES.with(|probes| probes.set(probes.get() + 1));
            if taken.insert(candidate.clone()) {
                break candidate;
            }
        };
        emitted.insert(unique.clone());
        out.push((unique, item));
    }
    out.into_iter().collect()
}

/// Whether `needle` occurs in `haystack`; an empty needle never does.
#[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
pub(crate) fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// `text` as the serializer writes it inside a JSON string, without the
/// quotes.
#[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
fn serialized_text(text: &str) -> Vec<u8> {
    match boneli_json::to_vec(&Value::String(text.to_owned())) {
        Ok(bytes) if bytes.len() >= 2 => bytes[1..bytes.len() - 1].to_vec(),
        _ => text.as_bytes().to_vec(),
    }
}

/// `bytes` with every non-overlapping `from`, left to right, replaced by
/// `to`.
#[cfg_attr(not(test), expect(dead_code, reason = "used by the adapter of part 2"))]
fn replace_bytes(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    if from.is_empty() || !contains(bytes, from) {
        return bytes.to_vec();
    }
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at..].starts_with(from) {
            out.extend_from_slice(to);
            at += from.len();
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        /// Suffix probes of `unique_keys` on this thread.
        pub(crate) static SUFFIX_PROBES: Cell<usize> = const { Cell::new(0) };
    }
    use crate::invocation::tests::playbooks;

    /// The `b64token` alphabet before the padding.
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/";

    /// A fresh random token of `length` bytes, uppercase ASCII letters and
    /// digits in turn, with a `/` at byte 10, so that a JSON `\/` escape can
    /// hide it. Never a real credential. No text the tests compare against
    /// alternates uppercase letters and digits, so finding any 4-byte window
    /// of the token in an output is a leak, never chance.
    pub(crate) fn random_token_text(length: usize) -> String {
        let mut random = vec![0u8; length];
        boneli_https::fill_random(&mut random).expect("random bytes");
        let mut text: Vec<u8> = random
            .iter()
            .enumerate()
            .map(|(i, b)| {
                if i % 2 == 0 {
                    b'A' + b % 26
                } else {
                    b'0' + b % 10
                }
            })
            .collect();
        if length > 10 {
            text[10] = b'/';
        }
        String::from_utf8(text).expect("ASCII")
    }

    /// A fresh random token of 64 bytes.
    pub(crate) fn random_token() -> OauthToken {
        OauthToken::new(random_token_text(64)).expect("token")
    }

    #[test]
    fn token_length_floor_is_27() {
        assert_eq!(
            OauthToken::new(random_token_text(26)),
            Err(TokenProblem::TooShort { length: 26 })
        );
        assert!(OauthToken::new(random_token_text(27)).is_ok());
        assert_eq!(MIN_TOKEN_BYTES, 160_usize.div_ceil(6));
    }

    #[test]
    fn token_length_ceiling_is_8192() {
        assert!(OauthToken::new(random_token_text(8_192)).is_ok());
        assert_eq!(
            OauthToken::new(random_token_text(8_193)),
            Err(TokenProblem::TooLong { length: 8_193 })
        );
    }

    #[test]
    fn token_charset_is_rfc6750_b64token() {
        let base = random_token_text(40);
        for (insert, name) in [
            (" ", "space"),
            ("\t", "tab"),
            ("\n", "newline"),
            ("\u{00A0}", "no-break space"),
            ("\u{200B}", "zero-width space"),
            ("\u{0430}", "Cyrillic a"),
            ("=", "inner padding"),
            ("\"", "quote"),
            ("\\", "backslash"),
        ] {
            let text = format!("{}{insert}{}", &base[..20], &base[20..]);
            assert_eq!(
                OauthToken::new(text),
                Err(TokenProblem::InvalidByte { offset: 20 }),
                "{name}"
            );
        }
        let every = String::from_utf8(ALPHABET.to_vec()).expect("ASCII");
        assert!(OauthToken::new(every).is_ok());
        assert!(OauthToken::new(format!("{base}==")).is_ok());
        assert!(OauthToken::new(format!("{base}=")).is_ok());
        assert_eq!(
            OauthToken::new("=".repeat(40)),
            Err(TokenProblem::InvalidByte { offset: 0 })
        );
        // Padding counts toward the length.
        assert!(OauthToken::new(format!("{}=", random_token_text(26))).is_ok());
        // The error never formats the value.
        let bad = format!("{} ", random_token_text(40));
        let problem = OauthToken::new(bad.clone()).expect_err("space");
        assert!(!problem.to_string().contains(&bad[..20]));
    }

    /// Whether `text` holds any 4-byte window of `token`.
    pub(crate) fn holds_part_of(text: &str, token: &str) -> bool {
        token
            .as_bytes()
            .windows(4)
            .any(|w| contains(text.as_bytes(), w))
    }

    #[test]
    fn token_debug_prints_nothing() {
        let token = random_token();
        let value = token.expose().to_owned();
        let access = Access::Subscription(token.clone());
        for printed in [
            format!("{token:?}"),
            format!("{token:#?}"),
            format!("{access:?}"),
            format!("{access:#?}"),
        ] {
            assert!(!holds_part_of(&printed, &value), "{printed}");
        }
        assert_eq!(format!("{token:?}"), "OauthToken(redacted)");
        let redactor = Redactor::new(&access, &playbooks()).expect("redactor");
        assert!(!holds_part_of(&format!("{redactor:?}"), &value));
    }

    #[test]
    fn access_environment_is_the_token_variable() {
        let token = random_token();
        let value = token.expose().to_owned();
        assert_eq!(
            access_environment(&Access::Subscription(token)),
            vec![(TOKEN_VARIABLE.to_owned(), value)]
        );
    }

    #[test]
    fn playbook_holding_the_token_is_refused() {
        let token = random_token();
        let access = Access::Subscription(token.clone());
        let mut set = playbooks();
        set.fix_mut().system = format!("Placeholder system text {} end.", token.expose());
        let problem = Redactor::new(&access, &set).expect_err("held");
        assert_eq!(problem.id, set.fix_mut().id);
        assert!(!holds_part_of(&problem.to_string(), token.expose()));
        let mut set = playbooks();
        set.fix_mut().task = format!("Task {}", token.expose());
        assert!(Redactor::new(&access, &set).is_err());
        assert!(Redactor::new(&access, &playbooks()).is_ok());
    }

    #[test]
    fn token_in_stderr_never_reaches_the_detail() {
        let token = random_token();
        let access = Access::Subscription(token.clone());
        let redactor = Redactor::new(&access, &playbooks()).expect("redactor");
        let mut stderr = b"error: \xff request failed with ".to_vec();
        stderr.extend_from_slice(token.expose().as_bytes());
        stderr.extend_from_slice(b" in the header\n");
        let detail = redactor.stderr_detail(&stderr);
        assert!(!holds_part_of(&detail, token.expose()), "{detail}");
        assert!(
            detail.contains("with [credential] in the header"),
            "{detail}"
        );
    }

    #[test]
    fn stderr_is_redacted_before_it_is_cut() {
        let token = random_token();
        let access = Access::Subscription(token.clone());
        let redactor = Redactor::new(&access, &playbooks()).expect("redactor");
        // A cut of the raw output by `cap_detail` would keep 1,048,576 bytes
        // minus its marker; place the token across that cut, at its first,
        // middle and last straddling offsets and on either side.
        let marker_len = " [truncated, 1048640 bytes in all]".len();
        let cut = boneli_app::MAX_DETAIL_BYTES - marker_len;
        let length = token.expose().len();
        for start in [
            cut - length,
            cut - length + 1,
            cut - length / 2,
            cut - 1,
            cut,
        ] {
            let mut stderr = vec![b'x'; start];
            stderr.extend_from_slice(token.expose().as_bytes());
            stderr.resize(boneli_app::MAX_DETAIL_BYTES + 64, b'y');
            let detail = redactor.stderr_detail(&stderr);
            assert!(detail.len() <= boneli_app::MAX_DETAIL_BYTES);
            // The filler `x` and `y` holds no window of the token, so only
            // the bytes around the token's place can.
            let near = &detail[start - length..];
            assert!(!holds_part_of(near, token.expose()), "start {start}");
            if start + CREDENTIAL_MARKER.len() <= cut {
                assert!(detail.contains(CREDENTIAL_MARKER), "start {start}");
            }
        }
    }

    #[test]
    fn redact_bytes_matches_redact_text() {
        let token = random_token();
        let access = Access::Subscription(token.clone());
        let set = playbooks();
        let redactor = Redactor::new(&access, &set).expect("redactor");
        let text = format!(
            "a {} b {} c {} d",
            token.expose(),
            set.triage().system,
            set.fix().task
        );
        assert_eq!(
            redactor.redact_bytes(text.as_bytes()),
            redactor.redact_text(&text).into_bytes()
        );
        assert!(redactor.contains_token(text.as_bytes()));
        assert!(!redactor.contains_token(redactor.redact_text(&text).as_bytes()));
    }

    #[test]
    fn redacted_keys_stay_unique() {
        let token = random_token();
        let access = Access::Subscription(token.clone());
        let redactor = Redactor::new(&access, &playbooks()).expect("redactor");
        let mut object = Object::new();
        object.insert(format!("k{}", token.expose()), 1u64);
        object.insert("k[credential]", 2u64);
        object.insert("k[credential] #2", 3u64);
        let mut value = Value::Object(object);
        let counts = redactor.redact_value(&mut value);
        assert_eq!(counts.credential, 1);
        assert_eq!(counts.values, 4);
        let keys: Vec<&str> = value.as_object().expect("object").keys().collect();
        assert_eq!(
            keys,
            ["k[credential]", "k[credential] #3", "k[credential] #2"]
        );
    }

    #[test]
    fn colliding_keys_take_linear_suffix_probes() {
        // Keys of L slots, each the fix task or its own marker, all redact
        // to one text: 2^L keys collide.
        let token = random_token();
        let set = playbooks();
        let redactor = Redactor::new(&Access::Subscription(token), &set).expect("redactor");
        let task = set.fix().task.clone();
        let marker = "[playbook f 1]";
        let slots = 10;
        let mut object = Object::new();
        for bits in 0..1u32 << slots {
            let key: String = (0..slots)
                .map(|i| {
                    if bits >> i & 1 == 1 {
                        task.as_str()
                    } else {
                        marker
                    }
                })
                .collect();
            object.insert(key, u64::from(bits));
        }
        let m = object.len();
        let mut value = Value::Object(object);
        SUFFIX_PROBES.with(|probes| probes.set(0));
        redactor.redact_value(&mut value);
        let probes = SUFFIX_PROBES.with(Cell::get);
        assert_eq!(probes, m - 1, "every duplicate takes one probe");
        let keys: BTreeSet<&str> = value.as_object().expect("object").keys().collect();
        assert_eq!(keys.len(), m, "no member is lost");
        // Suffixes already held by members cost one failed probe each.
        let mut members: Vec<(String, Value)> = (2..1_002)
            .map(|n| (format!("x #{n}"), Value::Null))
            .collect();
        members.extend((0..2_000).map(|_| ("x".to_owned(), Value::Null)));
        let m = members.len();
        SUFFIX_PROBES.with(|probes| probes.set(0));
        let object = unique_keys(members);
        let probes = SUFFIX_PROBES.with(Cell::get);
        assert!(probes <= 2 * m, "{probes} probes for {m} members");
        assert_eq!(probes, 1_999 + 1_000);
        assert_eq!(object.len(), m);
    }
}

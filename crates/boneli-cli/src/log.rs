//! The log (ADR-093, D3): one JSON object per line on standard error, its
//! members always in the order `t` (Unix time in ms), `level`, `event`,
//! then the event's own. A command's result goes to standard output, so
//! the two never mix.

use std::fmt;
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use boneli_app::FaultOrigin;
use boneli_json::{Object, Value, to_string};

/// How much a line matters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// What the program did.
    Info,
    /// Something is off, and the program goes on.
    Warn,
    /// The program ends, or a run fails, because of it.
    Error,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Error => "error",
        }
    }
}

/// The log; clones write to the same place, one whole line at a time.
#[derive(Clone)]
pub struct Log {
    out: Arc<Mutex<Box<dyn Write + Send>>>,
    clock: fn() -> u64,
}

impl fmt::Debug for Log {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Log").finish_non_exhaustive()
    }
}

/// The Unix time in milliseconds; 0 for a clock before 1970.
pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

impl Log {
    /// The log on standard error.
    pub fn stderr() -> Log {
        Log::to(io::stderr())
    }

    /// A log that writes to `out`.
    pub fn to(out: impl Write + Send + 'static) -> Log {
        Log {
            out: Arc::new(Mutex::new(Box::new(out))),
            clock: unix_ms,
        }
    }

    /// Writes one line. A write that fails is dropped: there is nowhere
    /// left to say so, and a run does not fail for its log.
    pub fn event<'a>(
        &self,
        level: Level,
        event: &str,
        fields: impl IntoIterator<Item = (&'a str, Value)>,
    ) {
        let line = render((self.clock)(), level, event, fields);
        let mut out = self.out.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = out.write_all(line.as_bytes()).and_then(|()| out.flush());
    }
}

fn render<'a>(
    t: u64,
    level: Level,
    event: &str,
    fields: impl IntoIterator<Item = (&'a str, Value)>,
) -> String {
    let mut object = Object::new();
    object.insert("t", t);
    object.insert("level", level.as_str());
    object.insert("event", event);
    for (key, value) in fields {
        object.insert(key, value);
    }
    // Only a value nested deeper than 512 fails; no event has one.
    let line = to_string(&Value::Object(object))
        .unwrap_or_else(|_| format!(r#"{{"t":{t},"level":"error","event":"log.unrenderable"}}"#));
    let mut line = inert(&line);
    line.push('\n');
    line
}

/// Whether a terminal may act on `c` although JSON leaves it as it is:
/// DEL, the C1 controls (U+0080 to U+009F, which a terminal reading UTF-8
/// may take as escape sequences), the line and paragraph separators, and
/// the bidirectional marks, embeddings, overrides and isolates, which
/// reorder what a reader sees. A field can hold text a workload or an
/// agent wrote (a port error with a command's output).
pub(crate) fn acts_on_a_terminal(c: char) -> bool {
    matches!(
        c,
        '\u{7f}'..='\u{9f}'
            | '\u{61c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// A rendered line with every character [`acts_on_a_terminal`] written
/// as a JSON `\\uXXXX` escape. Such characters stand only inside JSON
/// strings, so the line reads back as the same object.
fn inert(line: &str) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(line.len());
    for c in line.chars() {
        if acts_on_a_terminal(c) {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// Bytes that need not be UTF-8, as text no two byte strings share: a
/// backslash is doubled and every byte that is no UTF-8 becomes `\xHH`.
pub fn escaped(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        out.push_str(&chunk.valid().replace('\\', "\\\\"));
        for byte in chunk.invalid() {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    out
}

/// A path as a field: its bytes, [`escaped`].
pub fn path(path: &Path) -> Value {
    use std::os::unix::ffi::OsStrExt;
    Value::from(escaped(path.as_os_str().as_bytes()))
}

/// Whose a failure is, as the field `origin` (ADR-087).
pub fn origin(origin: FaultOrigin) -> Value {
    Value::from(match origin {
        FaultOrigin::Host => "host",
        FaultOrigin::Workload => "workload",
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use boneli_json::{Limits, parse};

    /// A log a test reads back.
    #[derive(Clone, Default)]
    pub(crate) struct Lines(Arc<Mutex<Vec<u8>>>);

    impl Write for Lines {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("lines").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Lines {
        pub(crate) fn log() -> (Log, Lines) {
            let lines = Lines::default();
            (Log::to(lines.clone()), lines)
        }

        /// Every line as its object.
        pub(crate) fn objects(&self) -> Vec<Object> {
            let bytes = self.0.lock().expect("lines").clone();
            let text = String::from_utf8(bytes).expect("UTF-8");
            text.lines().map(object).collect()
        }

        /// The events' names in order.
        pub(crate) fn events(&self) -> Vec<String> {
            self.objects().iter().map(|o| text(o, "event")).collect()
        }
    }

    fn object(line: &str) -> Object {
        let limits = Limits::new(1 << 20, 8, 1000).expect("limits");
        match parse(line.as_bytes(), &limits).expect("a JSON line") {
            Value::Object(o) => o,
            other => panic!("{other:?}"),
        }
    }

    pub(crate) fn text(object: &Object, key: &str) -> String {
        object
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("no text {key} in {object:?}"))
            .to_owned()
    }

    #[test]
    fn log_lines_round_trip() {
        let fields = [
            ("quote", Value::from("a \"b\" \\ c")),
            ("control", Value::from("x\ny\r\t\u{0}\u{1b}[31m")),
            ("bytes", Value::from(escaped(b"/a\\b\xff\xc3(\xe2\x82"))),
            ("n", Value::from(u64::MAX)),
            ("list", Value::from(vec![Value::from("\u{2028}")])),
        ];
        let line = render(1_700_000_000_000, Level::Warn, "a.b", fields.clone());
        assert_eq!(line.matches('\n').count(), 1);
        assert!(line.ends_with('\n'));
        let mut want = Object::new();
        want.insert("t", 1_700_000_000_000u64);
        want.insert("level", "warn");
        want.insert("event", "a.b");
        for (key, value) in fields {
            want.insert(key, value);
        }
        let got = object(line.trim_end());
        assert_eq!(got, want);
        let keys: Vec<_> = got.iter().map(|(k, _)| k.to_owned()).collect();
        assert_eq!(keys[..3], ["t", "level", "event"]);
    }

    /// No byte is lost, and no two byte strings give one text.
    #[test]
    fn bytes_escape_one_to_one() {
        assert_eq!(escaped(b"/a\xff"), "/a\\xff");
        assert_eq!(escaped(b"/a\\xff"), "/a\\\\xff");
        assert_eq!(escaped("/\u{17e}".as_bytes()), "/\u{17e}");
        assert_eq!(escaped(b"\xe2\x82"), "\\xe2\\x82");
        assert_eq!(escaped(b""), "");
    }

    /// Characters a terminal may act on although JSON leaves them alone
    /// (C1 controls, separators, bidirectional overrides) are written as
    /// escapes, and the line reads back as the same object (review run 1
    /// of #421).
    #[test]
    fn terminal_controls_are_escaped() {
        let hostile = "a\u{7f}\u{80}\u{9b}2J\u{9f}\u{61c}\u{200e}\u{200f}\u{2028}\u{2029}\u{202a}\u{202e}\u{2066}\u{2069}z \u{a0}\u{17e}\u{200b}\u{202f}";
        let line = render(1, Level::Info, "a.b", [("text", Value::from(hostile))]);
        // Each end of every range, by a list of its own.
        let acted_on = [
            0x7f, 0x80, 0x9b, 0x9f, 0x61c, 0x200e, 0x200f, 0x2028, 0x2029, 0x202a, 0x202e, 0x2066,
            0x2069,
        ];
        for code in acted_on {
            let c = char::from_u32(code).expect("a character");
            assert!(hostile.contains(c), "{code:04x} is not in the input");
            assert!(!line.contains(c), "{code:04x} raw in {line:?}");
            assert!(
                line.contains(&format!("\\u{code:04x}")),
                "{code:04x}: {line}"
            );
        }
        // What a terminal does not act on stays as it was.
        assert!(line.contains("z \u{a0}\u{17e}\u{200b}\u{202f}"), "{line}");
        assert_eq!(text(&object(line.trim_end()), "text"), hostile);
    }

    #[test]
    fn origins_have_their_words() {
        assert_eq!(origin(FaultOrigin::Host), Value::from("host"));
        assert_eq!(origin(FaultOrigin::Workload), Value::from("workload"));
    }
}

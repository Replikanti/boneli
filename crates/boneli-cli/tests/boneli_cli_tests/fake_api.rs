//! A copy of `boneli-acceptance`'s `tests/agent/fake_api.rs` for the run
//! of `boneli run` on the fake API (ADR-106, D10) and the debug runs, one
//! fake per job session, each with its job's script (ADR-114): a composition root
//! depends on no other root, so the two cannot share it. What follows is
//! its text, unchanged but for the hash helper, so the parts this run
//! does not use stay.
//!
//! A fake Anthropic Messages API on the egress broker's socket, for the
//! real `claude` in a pod with no model call (ADR-053, D5 and part 3's
//! no-model checks).
//!
//! The pinned binary is pointed at it with `ANTHROPIC_BASE_URL` on the
//! shim's loopback port, which `NO_PROXY` keeps direct, so its API
//! requests arrive here as plain HTTP/1.1 through the shim's forward.
//! `POST /v1/messages` is answered from a script, turn by turn, with the
//! documented streaming events; a request that does not carry the test's
//! system marker (a side request, such as a title) gets one short text
//! turn. A scripted turn can be the API's refusal of a prompt over the
//! window, which drives claude into compaction, or the API being
//! overloaded (`529`), which claude retries; a compaction's summary
//! request, recognized by the build's own instruction, gets a summary.
//! `POST /v1/messages/count_tokens` gets a count, every `CONNECT`
//! `403`, everything else `404`. The strict arm answers a
//! `POST /v1/messages` that carries a message of role `system` with
//! `400` and the error message `capability_rejected: mid_conv_system`,
//! the class token the pinned build documents for a gateway that refuses
//! such a message and matches to fall back to requests without one (read
//! in the binary); the default arm accepts it. Every exchange is kept: the request line,
//! the header names, a SHA-256 of the credential header's value (never
//! the value) and the body. std only, plus boneli-json and boneli-https's
//! SHA-256: no new crate.

#![allow(
    dead_code,
    reason = "a whole copy: the run and debug tests use part of it"
)]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use boneli_json::{Object, Value};

/// One scripted model turn.
#[derive(Clone, Debug)]
pub enum Turn {
    /// A `tool_use` block of the tool, with this input object.
    Tool(&'static str, Value),
    /// A text block and `end_turn`.
    Text(String),
    /// The API's refusal of a prompt over the model's window: `400` with
    /// the message the pinned build matches (`prompt is too long: <n>
    /// tokens > <m> maximum`, read in the binary). Answered once; every
    /// main-loop request after it gets a `done` text turn.
    TooLong,
    /// The API's `529` `overloaded_error`, at every main-loop request that
    /// reaches it (no assistant turn follows, so a retry reaches it
    /// again): what claude's own retries add to a job's requests (T11).
    Overloaded,
    /// The API's refusal of a request it cannot take: `400`
    /// `invalid_request_error` naming the tool's input schema, at every
    /// main-loop request that reaches it. The message is a placeholder of
    /// the form, not one the API was seen to send; the live test's report
    /// must name such a refusal (`environment.api_refused_schema`).
    Invalid,
}

/// A request the fake answered.
#[derive(Clone, Debug)]
pub struct Exchange {
    /// The request line.
    pub line: String,
    /// The header names, lowercase, in order.
    pub header_names: Vec<String>,
    /// The SHA-256 (hex) of the `authorization` or `x-api-key` value, and
    /// which of the two it was.
    pub credential: Option<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
    /// What the fake answered.
    pub status: u16,
    /// For `POST /v1/messages`: whether it was a main-loop turn (it held
    /// the marker), and which.
    pub turn: Option<usize>,
    /// Whether it was a compaction's summary request (it held the pinned
    /// build's summary instruction), answered with a summary block.
    pub summary: bool,
}

#[derive(Default)]
struct State {
    exchanges: Vec<Exchange>,
    /// Connections that ended before a whole request was read.
    broken: Vec<String>,
    /// Whether a [`Turn::TooLong`] was answered.
    refused: bool,
}

/// The fake, listening on a Unix socket the pod's broker `egress` names.
pub struct FakeApi {
    /// The socket's path.
    pub path: String,
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    dir: PathBuf,
}

fn lock(state: &Mutex<State>) -> std::sync::MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The limits the fake parses request bodies under: a spilled tool
/// output, the system prompt and the tool schemas stay far below them.
fn body_limits() -> boneli_json::Limits {
    boneli_json::Limits::new(64 << 20, 256, 1 << 22).expect("limits")
}

impl FakeApi {
    /// A fake in `dir` (created, removed on drop) that answers main-loop
    /// requests, those whose body holds `marker`, with `script`; `strict`
    /// refuses a request with a `system`-role message.
    pub fn new(dir: PathBuf, marker: String, script: Vec<Turn>, strict: bool) -> FakeApi {
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).expect("the fake's directory");
        let socket = dir.join("egress.sock");
        let listener = UnixListener::bind(&socket).expect("bind the fake API");
        listener.set_nonblocking(true).expect("nonblocking");
        let state = Arc::new(Mutex::new(State::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let script = Arc::new(script);
        let marker = Arc::new(marker);
        let thread = {
            let state = Arc::clone(&state);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let state = Arc::clone(&state);
                            let script = Arc::clone(&script);
                            let marker = Arc::clone(&marker);
                            std::thread::spawn(move || {
                                serve(stream, &state, &script, &marker, strict)
                            });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(e) => panic!("accept: {e}"),
                    }
                }
            })
        };
        FakeApi {
            path: socket.to_str().expect("a UTF-8 path").to_owned(),
            state,
            stop,
            thread: Some(thread),
            dir,
        }
    }

    /// Every exchange so far, in order of completion.
    pub fn exchanges(&self) -> Vec<Exchange> {
        lock(&self.state).exchanges.clone()
    }

    /// Connections that broke before a whole request.
    pub fn broken(&self) -> Vec<String> {
        lock(&self.state).broken.clone()
    }

    /// The hosts of every `CONNECT`.
    pub fn connects(&self) -> Vec<String> {
        self.exchanges()
            .iter()
            .filter_map(|e| e.line.strip_prefix("CONNECT "))
            .map(|rest| rest.split(' ').next().unwrap_or("").to_owned())
            .collect()
    }

    /// The parsed bodies of the main-loop requests, by turn.
    pub fn main_requests(&self) -> Vec<(usize, Value)> {
        self.exchanges()
            .iter()
            .filter_map(|e| {
                let turn = e.turn?;
                let body = boneli_json::parse(&e.body, &body_limits()).ok()?;
                Some((turn, body))
            })
            .collect()
    }

    /// The `tool_result` blocks the main-loop requests carried, in turn
    /// order, each once: `(tool_use_id, is_error, text)`.
    pub fn tool_results(&self) -> Vec<(String, bool, String)> {
        let mut out: Vec<(String, bool, String)> = Vec::new();
        for (_, body) in self.main_requests() {
            let Some(messages) = body.get("messages").and_then(Value::as_array) else {
                continue;
            };
            for message in messages {
                let Some(content) = message.get("content").and_then(Value::as_array) else {
                    continue;
                };
                for block in content {
                    if block.get("type").and_then(Value::as_str) != Some("tool_result") {
                        continue;
                    }
                    let id = block
                        .get("tool_use_id")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    if out.iter().any(|(seen, _, _)| *seen == id) {
                        continue;
                    }
                    let is_error = block
                        .get("is_error")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    out.push((id, is_error, text_of(block.get("content"))));
                }
            }
        }
        out.sort_by_key(|(id, _, _)| {
            id.strip_prefix("toolu_boneli_")
                .and_then(|n| n.parse::<usize>().ok())
                .unwrap_or(usize::MAX)
        });
        out
    }
}

/// The text of a `tool_result` content: a string, or the text blocks of
/// an array, joined.
pub fn text_of(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(blocks)) => blocks
            .iter()
            .filter_map(|b| b.get("text").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

impl Drop for FakeApi {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A request read off the stream.
struct Request {
    line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Reads one request; `Ok(None)` at a clean end before its first byte.
fn read_request(reader: &mut BufReader<UnixStream>) -> Result<Option<Request>, String> {
    let mut line = Vec::new();
    let n = reader
        .read_until(b'\n', &mut line)
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Ok(None);
    }
    let line = String::from_utf8_lossy(&line).trim_end().to_owned();
    let mut headers = Vec::new();
    loop {
        let mut raw = Vec::new();
        reader
            .read_until(b'\n', &mut raw)
            .map_err(|e| e.to_string())?;
        if raw.is_empty() {
            return Err(format!("the head of {line:?} ended early"));
        }
        let text = String::from_utf8_lossy(&raw).trim_end().to_owned();
        if text.is_empty() {
            break;
        }
        let (name, value) = text
            .split_once(':')
            .ok_or_else(|| format!("a header line without ':' in {line:?}"))?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    let header = |name: &str| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    };
    let mut body = Vec::new();
    if header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        loop {
            let mut size = Vec::new();
            reader
                .read_until(b'\n', &mut size)
                .map_err(|e| e.to_string())?;
            let size = String::from_utf8_lossy(&size);
            let size = size.trim().split(';').next().unwrap_or("");
            let size = usize::from_str_radix(size, 16).map_err(|e| e.to_string())?;
            if size == 0 {
                // Trailers up to the empty line.
                loop {
                    let mut t = Vec::new();
                    reader
                        .read_until(b'\n', &mut t)
                        .map_err(|e| e.to_string())?;
                    if t.is_empty() || t == b"\r\n" || t == b"\n" {
                        break;
                    }
                }
                break;
            }
            let start = body.len();
            body.resize(start + size, 0);
            reader
                .read_exact(&mut body[start..])
                .map_err(|e| e.to_string())?;
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).map_err(|e| e.to_string())?;
        }
    } else if let Some(length) = header("content-length") {
        let length: usize = length.parse().map_err(|_| "a bad content-length")?;
        body.resize(length, 0);
        reader.read_exact(&mut body).map_err(|e| e.to_string())?;
    }
    Ok(Some(Request {
        line,
        headers,
        body,
    }))
}

/// Serves one connection until it closes or asks to.
fn serve(stream: UnixStream, state: &Mutex<State>, script: &[Turn], marker: &str, strict: bool) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let mut writer = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    loop {
        let request = match read_request(&mut reader) {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err(e) => {
                lock(state).broken.push(e);
                return;
            }
        };
        let close = request
            .headers
            .iter()
            .any(|(n, v)| n == "connection" && v.eq_ignore_ascii_case("close"));
        let (status, content_type, body, turn, summary) =
            answer(&request, state, script, marker, strict);
        let credential = request
            .headers
            .iter()
            .find(|(n, _)| n == "authorization" || n == "x-api-key")
            .map(|(n, v)| (n.clone(), hex(&boneli_https::Sha256::digest(v.as_bytes()))));
        lock(state).exchanges.push(Exchange {
            line: request.line.clone(),
            header_names: request.headers.iter().map(|(n, _)| n.clone()).collect(),
            credential,
            body: request.body,
            status,
            turn,
            summary,
        });
        let reason = match status {
            200 => "OK",
            400 => "Bad Request",
            403 => "Forbidden",
            529 => "Overloaded",
            _ => "Not Found",
        };
        let is_connect = request.line.starts_with("CONNECT ");
        let head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
             request-id: req_boneli_fake\r\nConnection: {}\r\n\r\n",
            body.len(),
            if close || is_connect {
                "close"
            } else {
                "keep-alive"
            }
        );
        if writer.write_all(head.as_bytes()).is_err() || writer.write_all(&body).is_err() {
            return;
        }
        let _ = writer.flush();
        if close || is_connect {
            return;
        }
    }
}

/// The opening of the pinned build's instruction in a compaction's
/// summary request (read in the binary).
const SUMMARY_INSTRUCTION: &str = "Your task is to create a detailed summary of";

/// The answer to one request: status, content type, body, the turn and
/// whether it was a summary request.
fn answer(
    request: &Request,
    state: &Mutex<State>,
    script: &[Turn],
    marker: &str,
    strict: bool,
) -> (u16, &'static str, Vec<u8>, Option<usize>, bool) {
    let mut parts = request.line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or("");
    if method == "CONNECT" {
        return (403, "text/plain", Vec::new(), None, false);
    }
    if method == "POST" && path == "/v1/messages/count_tokens" {
        return (
            200,
            "application/json",
            br#"{"input_tokens":10}"#.to_vec(),
            None,
            false,
        );
    }
    if method != "POST" || path != "/v1/messages" {
        return (
            404,
            "application/json",
            br#"{"type":"error","error":{"type":"not_found_error","message":"not served by the fake"}}"#
                .to_vec(),
            None,
            false,
        );
    }
    let Ok(body) = boneli_json::parse(&request.body, &body_limits()) else {
        return (
            404,
            "application/json",
            br#"{"type":"error","error":{"type":"invalid_request_error","message":"the fake could not parse the body"}}"#.to_vec(),
            None,
            false,
        );
    };
    let system_message = body
        .get("messages")
        .and_then(Value::as_array)
        .is_some_and(|m| {
            m.iter()
                .any(|x| x.get("role").and_then(Value::as_str) == Some("system"))
        });
    if strict && system_message {
        return (
            400,
            "application/json",
            br#"{"type":"error","error":{"type":"invalid_request_error","message":"capability_rejected: mid_conv_system"}}"#.to_vec(),
            None,
            false,
        );
    }
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or("claude-fake")
        .to_owned();
    let stream = body.get("stream").and_then(Value::as_bool) == Some(true);
    let text = String::from_utf8_lossy(&request.body);
    let summary = text.contains(SUMMARY_INSTRUCTION);
    let main = !summary && text.contains(marker);
    let (turn, scripted) = if summary {
        (
            None,
            Turn::Text("<summary>A placeholder summary.</summary>".to_owned()),
        )
    } else if main {
        let assistants = body
            .get("messages")
            .and_then(Value::as_array)
            .map_or(0, |m| {
                m.iter()
                    .filter(|x| x.get("role").and_then(Value::as_str) == Some("assistant"))
                    .count()
            });
        let scripted = script
            .get(assistants)
            .cloned()
            .unwrap_or_else(|| Turn::Text("done".to_owned()));
        let mut state = lock(state);
        let scripted = match scripted {
            _ if state.refused => Turn::Text("done".to_owned()),
            Turn::TooLong => {
                state.refused = true;
                return (
                    400,
                    "application/json",
                    br#"{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 250000 tokens > 200000 maximum"}}"#.to_vec(),
                    Some(assistants),
                    false,
                );
            }
            Turn::Invalid => {
                return (
                    400,
                    "application/json",
                    br#"{"type":"error","error":{"type":"invalid_request_error","message":"tools.0.custom.input_schema: placeholder refusal of a test"}}"#
                        .to_vec(),
                    Some(assistants),
                    false,
                );
            }
            Turn::Overloaded => {
                return (
                    529,
                    "application/json",
                    br#"{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}"#
                        .to_vec(),
                    Some(assistants),
                    false,
                );
            }
            other => other,
        };
        (Some(assistants), scripted)
    } else {
        (None, Turn::Text("ok".to_owned()))
    };
    let id = turn.map_or_else(|| "side".to_owned(), |t| t.to_string());
    if stream {
        (
            200,
            "text/event-stream",
            events(&id, &model, &scripted),
            turn,
            summary,
        )
    } else {
        (
            200,
            "application/json",
            message(&id, &model, &scripted),
            turn,
            summary,
        )
    }
}

fn json(value: Value) -> String {
    boneli_json::to_string(&value).expect("serialize")
}

fn object(members: Vec<(&str, Value)>) -> Value {
    Value::Object(
        members
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect::<Object>(),
    )
}

fn usage(output: u64) -> Value {
    object(vec![
        ("input_tokens", Value::from(10_u64)),
        ("output_tokens", Value::from(output)),
        ("cache_creation_input_tokens", Value::from(0_u64)),
        ("cache_read_input_tokens", Value::from(0_u64)),
    ])
}

fn stop_reason(turn: &Turn) -> &'static str {
    match turn {
        Turn::Tool(..) => "tool_use",
        Turn::Text(_) | Turn::TooLong | Turn::Overloaded | Turn::Invalid => "end_turn",
    }
}

/// The content block of `turn`, whole.
fn block(id: &str, turn: &Turn) -> Value {
    match turn {
        Turn::Tool(name, input) => object(vec![
            ("type", "tool_use".into()),
            ("id", format!("toolu_boneli_{id}").into()),
            ("name", (*name).into()),
            ("input", input.clone()),
        ]),
        Turn::Text(text) => object(vec![
            ("type", "text".into()),
            ("text", text.as_str().into()),
        ]),
        Turn::TooLong | Turn::Overloaded | Turn::Invalid => unreachable!("a refusal has no block"),
    }
}

/// A non-streaming answer.
fn message(id: &str, model: &str, turn: &Turn) -> Vec<u8> {
    json(object(vec![
        ("id", format!("msg_boneli_{id}").into()),
        ("type", "message".into()),
        ("role", "assistant".into()),
        ("model", model.into()),
        ("content", Value::Array(vec![block(id, turn)])),
        ("stop_reason", stop_reason(turn).into()),
        ("stop_sequence", Value::Null),
        ("usage", usage(5)),
    ]))
    .into_bytes()
}

/// The streaming answer: `message_start`, one content block's start,
/// delta and stop, `message_delta` and `message_stop`.
fn events(id: &str, model: &str, turn: &Turn) -> Vec<u8> {
    let mut out = String::new();
    let mut event = |name: &str, data: Value| {
        out.push_str(&format!("event: {name}\ndata: {}\n\n", json(data)));
    };
    event(
        "message_start",
        object(vec![
            ("type", "message_start".into()),
            (
                "message",
                object(vec![
                    ("id", format!("msg_boneli_{id}").into()),
                    ("type", "message".into()),
                    ("role", "assistant".into()),
                    ("model", model.into()),
                    ("content", Value::Array(Vec::new())),
                    ("stop_reason", Value::Null),
                    ("stop_sequence", Value::Null),
                    ("usage", usage(1)),
                ]),
            ),
        ]),
    );
    let (start, delta) = match turn {
        Turn::Tool(name, input) => (
            object(vec![
                ("type", "tool_use".into()),
                ("id", format!("toolu_boneli_{id}").into()),
                ("name", (*name).into()),
                ("input", Value::Object(Object::new())),
            ]),
            object(vec![
                ("type", "input_json_delta".into()),
                ("partial_json", json(input.clone()).into()),
            ]),
        ),
        Turn::Text(text) => (
            object(vec![("type", "text".into()), ("text", "".into())]),
            object(vec![
                ("type", "text_delta".into()),
                ("text", text.as_str().into()),
            ]),
        ),
        Turn::TooLong | Turn::Overloaded | Turn::Invalid => unreachable!("a refusal has no events"),
    };
    event(
        "content_block_start",
        object(vec![
            ("type", "content_block_start".into()),
            ("index", Value::from(0_u64)),
            ("content_block", start),
        ]),
    );
    event(
        "content_block_delta",
        object(vec![
            ("type", "content_block_delta".into()),
            ("index", Value::from(0_u64)),
            ("delta", delta),
        ]),
    );
    event(
        "content_block_stop",
        object(vec![
            ("type", "content_block_stop".into()),
            ("index", Value::from(0_u64)),
        ]),
    );
    event(
        "message_delta",
        object(vec![
            ("type", "message_delta".into()),
            (
                "delta",
                object(vec![
                    ("stop_reason", stop_reason(turn).into()),
                    ("stop_sequence", Value::Null),
                ]),
            ),
            ("usage", object(vec![("output_tokens", Value::from(5_u64))])),
        ]),
    );
    event(
        "message_stop",
        object(vec![("type", "message_stop".into())]),
    );
    out.into_bytes()
}

/// A tool input object from `(key, value)` string pairs.
pub fn input(members: &[(&str, &str)]) -> Value {
    object(members.iter().map(|(k, v)| (*k, Value::from(*v))).collect())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

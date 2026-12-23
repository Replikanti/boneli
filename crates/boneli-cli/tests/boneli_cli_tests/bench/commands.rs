//! What the agent's pods were told to run: every command is kept, and the
//! commands of each pod claude ran in are searched for the hidden values of
//! the cases, on the fake API and in the live round alike.

use std::collections::BTreeMap;
use std::ops::Deref;
use std::sync::{Arc, Mutex, PoisonError};

use boneli_agent_claude_code::REQUEST_PATH;
use boneli_app::{
    Command, ExecResult, LayerRef, Limits, RelativePath, Sandbox, SandboxError, SandboxId,
    SandboxSpec, ServiceRefusals, WorkspaceExport,
};
use boneli_json::Value;

/// One command of a pod.
pub(crate) struct Ran {
    pod: SandboxId,
    /// The command itself. It holds the credential: never print it.
    pub(crate) command: Command,
}

impl Ran {
    pub(crate) fn is_claude(&self) -> bool {
        self.command.args.iter().any(|a| a == "-p")
    }
}

pub(crate) type Told = Arc<Mutex<Vec<Ran>>>;

/// The sandbox port `inner`, a reference or a view of it, with each command
/// kept.
pub(crate) struct Recorded<S> {
    pub(crate) inner: S,
    pub(crate) told: Told,
}

impl<S> Recorded<S> {
    fn keep(&self, id: &SandboxId, command: &Command) {
        self.told
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Ran {
                pod: id.clone(),
                command: command.clone(),
            });
    }
}

impl<'a, S: Deref<Target = dyn Sandbox + 'a>> Sandbox for Recorded<S> {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        self.inner.create(spec)
    }
    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        self.keep(id, command);
        self.inner.exec(id, command, limits)
    }
    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
        self.keep(id, command);
        self.inner.start(id, command)
    }
    fn service_refusals(&self, id: &SandboxId) -> Result<Vec<ServiceRefusals>, SandboxError> {
        self.inner.service_refusals(id)
    }
    fn copy_out(&self, id: &SandboxId, path: &RelativePath) -> Result<Vec<u8>, SandboxError> {
        self.inner.copy_out(id, path)
    }
    fn export(&self, id: &SandboxId) -> Result<Vec<u8>, SandboxError> {
        self.inner.export(id)
    }
    fn export_with_skipped(&self, id: &SandboxId) -> Result<WorkspaceExport, SandboxError> {
        self.inner.export_with_skipped(id)
    }
    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        self.inner.seal(id, paths)
    }
    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.inner.release(layer)
    }
    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        self.inner.destroy(id)
    }
}

/// `value` as it stands inside a JSON string.
fn escaped(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

pub(crate) fn holds(hay: &[u8], value: &str) -> bool {
    [value.to_owned(), escaped(value)]
        .iter()
        .any(|v| hay.windows(v.len()).any(|w| w == v.as_bytes()))
}

/// What was searched and what was found: the pod, the text and the value's
/// number, never the value.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Searched {
    /// The pods claude ran in.
    pub(crate) pods: usize,
    pub(crate) commands: usize,
    /// The kind of each pod's job, as its request names it.
    pub(crate) jobs: Vec<String>,
    pub(crate) found: Vec<String>,
}

/// Searches everything the runner told the pods claude ran in: each
/// program, argument and environment value, and each file it wrote there
/// (the request and the workload's variables), put together from its
/// writers' chunks. None may hold a value of `hidden`. The two members of
/// a request that hand back the agent's earlier answers are its own words,
/// which may name the bug's line as well as the case does: they are
/// searched for `foreign`, what no agent can know.
pub(crate) fn search(told: &[Ran], hidden: &[String], foreign: &[String]) -> Searched {
    let mut pods: Vec<&SandboxId> = Vec::new();
    for ran in told.iter().filter(|r| r.is_claude()) {
        if !pods.contains(&&ran.pod) {
            pods.push(&ran.pod);
        }
    }
    let mut searched = Searched {
        pods: pods.len(),
        ..Searched::default()
    };
    for (n, pod) in pods.iter().enumerate() {
        let mut look = |what: &str, text: &str, values: &[String]| {
            for (i, value) in values.iter().enumerate() {
                if holds(text.as_bytes(), value) {
                    let pod = n + 1;
                    searched
                        .found
                        .push(format!("pod {pod}: {what} holds value {i} of a case"));
                }
            }
        };
        let mut files: BTreeMap<&str, String> = BTreeMap::new();
        for ran in told.iter().filter(|r| r.pod == **pod) {
            searched.commands += 1;
            let command = &ran.command;
            // A writer of the adapter: `sh -c <script> sh <path>`, the
            // chunk in `C`.
            let file = match command.args.as_slice() {
                [c, _, sh, path] if c == "-c" && sh == "sh" => Some(path.as_str()),
                _ => None,
            };
            look("a program", &command.program, hidden);
            for arg in &command.args {
                look("an argument", arg, hidden);
            }
            for (name, value) in &command.environment {
                match file {
                    Some(path) if name == "C" => files.entry(path).or_default().push_str(value),
                    _ => look("an environment value", value, hidden),
                }
            }
        }
        for (path, text) in files {
            if path != REQUEST_PATH {
                look("a file", &text, hidden);
                continue;
            }
            let (job, runner, own) = parts(&text);
            searched.jobs.push(job);
            look("the request", &runner, hidden);
            look("an earlier answer in the request", &own, foreign);
        }
    }
    searched
}

/// The request's job, the request as the runner wrote it, and the agent's
/// earlier answers in it. One that does not parse is the runner's whole.
fn parts(request: &str) -> (String, String, String) {
    let limits = boneli_json::Limits::new(1 << 24, 8, 100_000).expect("limits");
    let Ok(Value::Object(mut object)) = boneli_json::parse(request.as_bytes(), &limits) else {
        return (String::from("?"), request.to_owned(), String::new());
    };
    let job = object.get("job").and_then(Value::as_str).unwrap_or("?");
    let job = job.to_owned();
    let mut own = Vec::new();
    for member in ["test_paths", "analysis"] {
        own.extend(object.remove(member));
    }
    let text = |value: Value| boneli_json::to_string(&value).expect("a request nests 3 deep");
    (job, text(Value::Object(object)), text(Value::Array(own)))
}

/// A value is found in an argument, in an environment value and across the
/// chunks of a file; in the agent's own earlier answer only when no agent
/// can know it; and not in a pod claude did not run in.
#[test]
fn a_hidden_value_is_found_wherever_the_runner_wrote_it() {
    let ran = |pod: &str, args: &[&str], environment: &[(&str, &str)]| Ran {
        pod: SandboxId::new(String::from(pod)),
        command: Command {
            container: boneli_app::ContainerName::parse("app").expect("a name"),
            program: String::from("/bin/sh"),
            args: args.iter().map(|a| String::from(*a)).collect(),
            environment: environment
                .iter()
                .map(|(n, v)| (String::from(*n), String::from(*v)))
                .collect(),
        },
    };
    let writer = |path: &str, chunk: &str| ran("p", &["-c", "w", "sh", path], &[("C", chunk)]);
    let claude = || ran("p", &["-p", "a task"], &[]);
    let hidden = [String::from("amount <= limit"), String::from("case-0002")];
    let foreign = [String::from("case-0002")];
    let request = |title: &str, analysis: &str| {
        let text =
            format!(r#"{{"job":"fix","ticket":{{"title":"{title}"}},"analysis":"{analysis}"}}"#);
        let (one, two) = text.split_at(22);
        vec![
            writer(REQUEST_PATH, one),
            writer(REQUEST_PATH, two),
            claude(),
        ]
    };
    let found = |told: &[Ran]| search(told, &hidden, &foreign).found;
    let nothing: [&str; 0] = [];

    assert_eq!(found(&request("a title", "it is wrong")), nothing);
    let clean = search(&request("a title", "it is wrong"), &hidden, &foreign);
    assert_eq!(clean.jobs, ["fix"]);
    assert_eq!(
        found(&request("case-0002", "it is wrong")),
        ["pod 1: the request holds value 1 of a case"]
    );
    // The agent may say what the fix is; it cannot know a case's id.
    assert_eq!(found(&request("a title", "amount <= limit")), nothing);
    assert_eq!(
        found(&request("a title", "see case-0002")),
        ["pod 1: an earlier answer in the request holds value 0 of a case"]
    );
    let told = [
        ran("p", &["-p", "case-0002"], &[]),
        ran("p", &["true"], &[("X", "amount <= limit")]),
        writer("/tmp/other", "case-"),
        writer("/tmp/other", "0002"),
        ran("q", &["case-0002"], &[]),
    ];
    let searched = search(&told, &hidden, &foreign);
    assert_eq!((searched.pods, searched.commands), (1, 4));
    assert_eq!(
        searched.found,
        [
            "pod 1: an argument holds value 1 of a case",
            "pod 1: an environment value holds value 0 of a case",
            "pod 1: a file holds value 1 of a case",
        ]
    );
}

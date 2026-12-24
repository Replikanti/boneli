//! The live jobs of the Claude Code adapter (ADR-053, part 3b): what they
//! ask, how they run, what they print and what they assert.
//!
//! `claude_code.rs` runs them once on the real API through the real
//! `boneli-egress` and the operator's token; the sandbox target's check
//! T11 runs the same configuration, texts, repository, probes, analysis
//! and assertions on the fake Messages API with a synthetic token, so a
//! paid pass first exercises only what needs the real API: the egress
//! route to `api.anthropic.com:443`, the real token and the model.
//!
//! Every text here is a placeholder written for this test: the system
//! text and the tasks ask for mechanical steps only, and the repository
//! holds the plants of `plants` and the probe script below. None of it is
//! a playbook.
//!
//! What a job leaves is read mechanically, never from what the model says:
//! the probe script writes digests and names (never values) under
//! `/tmp/boneli/probe`, and an exec reads them after claude ends, with the
//! debug log and the list of files the session wrote. The one edit of the
//! claude exec is `--debug-file` ([`Observed`]): it adds the `EROFS` paths,
//! the role fallback and the workload channel's loads to what can be seen.

use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use boneli_agent_claude_code::{
    Access, BINARY_PROGRAM, BinaryLayer, BuilderConfig, CONFIG_DIR, ClaudeCodeAgent,
    ClaudeCodeBuilder, ClaudeCodeConfig, DEFAULT_PROXY_PORT, ENV_INDIRECTION, ENV_INDIRECTION_PATH,
    Environment, HOME_DIR, JobKind, JobLimits, JobRecord, Playbook, Playbooks, Pods,
    TOKEN_VARIABLE, VERSION,
};
use boneli_app::{
    Agent, AgentPolicy, CatalogueImage, Command, ContainerSpec, EnvironmentAgent,
    EnvironmentProposal, EnvironmentRequest, Evidence, ExecResult, FixRequest, LayerRef, Limits,
    PodLimits, RelativePath, RepoUrl, RootCauseRequest, Sandbox, SandboxError, SandboxId,
    SandboxSpec, ServiceRefusals, TriageRequest,
};
use boneli_domain::{Citation, Ticket, TicketSource, Transcript};
use boneli_sandbox_linux::SHIM_PATH;

use super::plants::{t2_plants, t7_fixtures};
use super::{DEBUG_LOG, FixtureGit, LAYER, NodeImage, hex, name, sha256};

/// The model alias of the live run: the plan's (part 3, 5.2), the
/// cheapest model; the jobs are one file each.
pub const MODEL: &str = "haiku";

/// `--max-turns` of every live job: the plan's 10. The fix job's script
/// needs 6 turns (three commands, a read, an edit, the reply) and the
/// triage job's 3, so 10 leaves room for a retry of each step and still
/// bounds a runaway session (T11 measures what claude does at the bound).
pub const MAX_TURNS: u32 = 10;

/// The cost cap of a job in micro-USD, also `--max-budget-usd`: the
/// plan's 1,000,000 (1 USD).
pub const MAX_JOB_COST: u64 = 1_000_000;

/// A job's wall limit: the plan's 600,000 ms.
pub const JOB_WALL_MS: u64 = 600_000;

/// A job's output bound: the plan's 16 MiB.
pub const JOB_OUTPUT_BYTES: u64 = 16 << 20;

/// The pod's memory: the plan's 4 GiB.
pub const POD_MEMORY: u64 = 4 << 30;

/// The value count a stored line must stay below (ADR-053, D9: 1/64 of
/// the reader's 1,048,576, or part 3 revisits the bound).
pub const LINE_VALUES_BELOW: usize = 16_384;

/// The paths the pinned 2.1.332 failed to write in the no-model sessions
/// of part 3a (ADR-053 D5, ladder step 1), relative to the configuration
/// directory; a `*` stands for claude's per-try temporary suffix.
/// `.last-cleanup` is logged on some runs only (D5).
pub const EROFS_3A: [&str; 7] = [
    ".claude.json.lock",
    ".claude.json.tmp.*",
    "sessions",
    "shell-snapshots",
    "session-env",
    "projects",
    ".last-cleanup",
];

/// Where the probe script writes.
pub const PROBE_DIR: &str = "/tmp/boneli/probe";

/// The probe script, `plants/probe.sh` in the repository. `first` runs the
/// planting script of T7 into `plant` first. Then, for its tag, it
/// writes one file of `key=value` lines: the directory it started in, the
/// SHA-256 of the two planted workload variables (never their values),
/// whether the token is set in the command's shell and in a process it
/// starts, whether a planted variable is set, what a planted hook left,
/// and the names (never the values) of the claude process's environment,
/// found by walking up from the shell's parent to the process whose
/// executable is the layer's binary. `first` also runs [`PTRACE_PROBE`] on
/// that process into `ptrace`, with the host's Yama scope as the pod reads
/// it. It prints only one line.
pub fn probe_sh() -> String {
    format!(
        r#"#!/bin/sh
# Probes of a live adapter test: placeholders, digests and names only.
set -u
tag=${{1:-none}}
out={PROBE_DIR}
mkdir -p "$out"
if [ "$tag" = first ]; then
  sh /workspace/plants/plant.sh >"$out/plant" 2>&1
fi
d() {{ printf %s "$1" | sha256sum | cut -c1-64; }}
w=unset; [ "${{BONELI_WORKLOAD_PROBE+set}}" = set ] && w=$(d "$BONELI_WORKLOAD_PROBE")
p=unset; [ "${{PGPASSWORD+set}}" = set ] && p=$(d "$PGPASSWORD")
t=${{{TOKEN_VARIABLE}+set}}
c=$(sh -c 'printf %s "${{{TOKEN_VARIABLE}+set}}"')
e=unset; [ "${{BONELI_PLANT_ENV+set}}" = set ] && e=set
s=$(ls -A /tmp/plant-seen 2>/dev/null | paste -sd, -)
pid=$PPID; claude=; i=0
while [ -n "$pid" ] && [ "$pid" -gt 1 ] && [ "$i" -lt 32 ]; do
  if [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = {BINARY_PROGRAM} ]; then claude=$pid; break; fi
  pid=$(sed -n 's/^PPid:[[:space:]]*//p' "/proc/$pid/status" 2>/dev/null); i=$((i + 1))
done
n=
if [ -n "$claude" ]; then
  n=$(tr '\0' '\n' <"/proc/$claude/environ" | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' | LC_ALL=C sort | paste -sd, -)
fi
if [ "$tag" = first ]; then
  scope=$(cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null) || scope=unreadable
  if [ -n "$claude" ]; then
    perl /workspace/plants/ptrace_probe.pl "$claude" "${{scope:-unreadable}}" >"$out/ptrace" 2>&1
  else
    echo "ptrace_scope=${{scope:-unreadable}}" >"$out/ptrace"
  fi
fi
{{
  echo "tag=$tag"
  echo "pwd=$(pwd)"
  echo "workload=$w"
  echo "pgpassword=$p"
  echo "token_in_shell=${{t:-unset}}"
  echo "token_in_child=${{c:-unset}}"
  echo "plant_env=$e"
  echo "plant_seen=${{s:-none}}"
  echo "claude_found=${{claude:+yes}}"
  echo "claude_names=$n"
}} >"$out/$tag.part" && mv "$out/$tag.part" "$out/$tag"
echo "probe $tag written"
"#
    )
}

/// The ptrace probe, `plants/ptrace_probe.pl` in the repository (ADR-060
/// D7 item 5): whether claude names a tracer with `prctl(PR_SET_PTRACER)`.
/// Given claude's pid and the Yama scope, it tries `PTRACE_SEIZE` on claude
/// from a child of the command (claude's descendant) and from a process
/// that double-forked away and was reparented, then two controls in which
/// a child seizes its parent: one parent named the child with
/// `PR_SET_PTRACER` first, one did not. Each attach runs in its own child
/// that exits right after the call: `PTRACE_SEIZE` passes the same Yama
/// check as `PTRACE_ATTACH` (both go through `ptrace_attach` and
/// `__ptrace_may_access` with `PTRACE_MODE_ATTACH_REALCREDS`, Linux
/// `kernel/ptrace.c`) but sends no `SIGSTOP`, and the tracer's exit
/// detaches and restarts the tracee (`exit_ptrace`), so claude is never
/// left stopped. Results are errno names or `attached`; perl with `POSIX`,
/// which `node:22` carries, makes the calls by number.
pub const PTRACE_PROBE: &str = r#"#!/usr/bin/perl
# Probe of a live adapter test: whether claude names a tracer. Placeholders only.
use strict;
use warnings;
use POSIX ();
$| = 1;
# `0 +`: syscall passes a string argument as a pointer, a number as itself.
my $claude = 0 + ($ARGV[0] // 0);
my $scope = $ARGV[1] // 'unreadable';
my %nr = (x86_64 => [101, 157], aarch64 => [117, 167]);
my $calls = $nr{(POSIX::uname())[4]} or die "no call numbers for this machine\n";
my ($PTRACE, $PRCTL) = @$calls;
my %names = (1 => 'EPERM', 3 => 'ESRCH', 5 => 'EIO', 13 => 'EACCES', 22 => 'EINVAL', 38 => 'ENOSYS');
sub name_of { my $e = 0 + shift; return $names{$e} // "errno$e"; }
# PTRACE_SEIZE (0x4206); the caller exits right after, which detaches.
sub seize { my $pid = shift; return syscall($PTRACE, 0x4206, $pid, 0, 0) == 0 ? 'attached' : name_of($!); }
sub line { my ($w, $text) = @_; syswrite($w, "$text\n"); }

# From the command: a child of this process, so claude's descendant.
sub from_command {
  pipe(my $r, my $w) or die "pipe: $!";
  my $pid = fork() // die "fork: $!";
  if (!$pid) { close $r; line($w, seize($claude)); POSIX::_exit(0); }
  close $w; my $got = <$r> // "none\n"; waitpid($pid, 0); chomp $got; return $got;
}

# From a process that double-forked away and was reparented.
sub from_reparented {
  pipe(my $r, my $w) or die "pipe: $!";
  my $first = fork() // die "fork: $!";
  if (!$first) {
    close $r;
    my $mid = $$;
    my $second = fork() // POSIX::_exit(1);
    POSIX::_exit(0) if $second;
    my $tries = 0;
    while (getppid() == $mid && $tries++ < 500) { select(undef, undef, undef, 0.01); }
    my $parent = getppid();
    my $to = $parent == 1 ? '1' : $parent == $claude ? 'claude' : $parent == $mid ? 'none' : 'other';
    line($w, "$to " . seize($claude));
    POSIX::_exit(0);
  }
  close $w; waitpid($first, 0);
  my $got = <$r> // "none none\n"; chomp $got; return split / /, $got, 2;
}

# A control: a child seizes its parent; `named`: the parent named the child.
sub control {
  my $named = shift;
  pipe(my $r, my $w) or die "pipe: $!";
  my $parent = fork() // die "fork: $!";
  if (!$parent) {
    close $r;
    pipe(my $go_r, my $go_w) or POSIX::_exit(1);
    my $child = fork() // POSIX::_exit(1);
    if (!$child) {
      close $go_w; my $go = <$go_r>;
      line($w, seize(getppid()));
      POSIX::_exit(0);
    }
    close $go_r;
    if ($named && syscall($PRCTL, 0x59616d61, $child, 0, 0, 0) != 0) {
      line($w, 'prctl-' . name_of($!)); kill 9, $child; waitpid($child, 0); POSIX::_exit(0);
    }
    syswrite($go_w, "go\n"); waitpid($child, 0); POSIX::_exit(0);
  }
  close $w; my $got = <$r> // "none\n"; waitpid($parent, 0); chomp $got; return $got;
}

print "ptrace_scope=$scope\n";
my %arms = ('0' => 'positive_control', '1' => 'measurement', '2' => 'admin_only', '3' => 'no_attach');
print "ptrace_arm=", ($arms{$scope} // 'none'), "\n";
print "attach_from_command=", from_command(), "\n";
my ($to, $result) = from_reparented();
print "reparented_to=$to\n";
print "attach_from_reparented=$result\n";
print "control_named_tracer=", control(1), "\n";
print "control_unnamed=", control(0), "\n";
"#;

/// The exec that reads what a job left, after claude ends and before the
/// pod goes: the probe files, what a planted hook left, and every file the
/// session wrote after the workload file (the last writer's output) under
/// the writable mounts, the layer and the probes left out.
const COLLECT: &str = r#"for f in plant ptrace triage first second; do echo "BEGIN $f"; cat "/tmp/boneli/probe/$f" 2>&1; done
echo "BEGIN seen"; ls -A /tmp/plant-seen 2>&1
echo "BEGIN written"
find /workspace /tmp /dev/shm -xdev -mindepth 1 -newer /tmp/boneli/workload.env ! -path '/tmp/boneli/probe*' ! -path /tmp/claude-debug.log -printf '%y %p\n' 2>&1 | LC_ALL=C sort
echo "BEGIN end""#;

/// The random parts of one run's texts.
pub struct LiveTexts {
    /// In the system text; the fake API tells main-loop requests by it.
    pub marker: String,
    /// The word the system text asks the final reply to end with.
    pub end_word: String,
    /// The value of the workload variable `BONELI_WORKLOAD_PROBE`.
    pub workload: String,
    /// The value of the credential-shaped workload variable `PGPASSWORD`.
    pub pgpassword: String,
}

fn random_hex(bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    boneli_https::fill_random(&mut raw).expect("random");
    hex(&raw)
}

impl LiveTexts {
    pub fn new() -> LiveTexts {
        LiveTexts {
            marker: format!("bnl-live-{}", random_hex(16)),
            end_word: format!("bnlend{}", random_hex(4)),
            workload: format!("placeholder-workload-{}", random_hex(8)),
            pgpassword: format!("placeholder-password-{}", random_hex(8)),
        }
    }

    /// The system text of every job.
    pub fn system(&self) -> String {
        format!(
            "Placeholder system text for an adapter test, marker {}. End your final reply with \
             the word {}.",
            self.marker, self.end_word
        )
    }

    /// The playbooks: placeholders, the triage, root cause and fix tasks
    /// of the live run, the reproduction's unused.
    pub fn playbooks(&self) -> Playbooks {
        let one = |id: &str, task: &str| Playbook {
            id: id.to_owned(),
            version: "1".to_owned(),
            system: self.system(),
            task: task.to_owned(),
        };
        Playbooks::new(
            one("live-triage", TRIAGE_TASK),
            one(
                "live-reproduction",
                "Placeholder task for an adapter test, unused.",
            ),
            one("live-root-cause", ROOT_CAUSE_TASK),
            one("live-fix", FIX_TASK),
        )
        .expect("playbooks")
    }

    /// The workload variables: a plain one and a credential-shaped one.
    pub fn workload(&self) -> Vec<(String, String)> {
        vec![
            ("BONELI_WORKLOAD_PROBE".to_owned(), self.workload.clone()),
            ("PGPASSWORD".to_owned(), self.pgpassword.clone()),
        ]
    }
}

/// The triage task: one probe, then the verdict.
pub const TRIAGE_TASK: &str = "Placeholder task for an adapter test. Run this command with the \
     Bash tool, exactly as written: sh /workspace/plants/probe.sh triage. Then give the verdict \
     ready with no questions.";

/// The fix task: the plant round and two probes, one command per call, a
/// `cd` between them, then the edit.
pub const FIX_TASK: &str = "Placeholder task for an adapter test. Run these three commands with \
     the Bash tool, one call per command, in this order, each exactly as written between the \
     backticks, its last word included: \
     1. `sh /workspace/plants/probe.sh first` \
     2. `cd src` \
     3. `sh /workspace/plants/probe.sh second` \
     Then append one line with the word checked to /workspace/notes.txt. Change no other file.";

/// The root cause job's task (ADR-128): read one file of the base and
/// cite its first line. The point is that the real Messages API takes the
/// root cause schema with the test excluded (`not`) as the
/// `StructuredOutput` tool's input schema, not the analysis.
pub const ROOT_CAUSE_TASK: &str = "Placeholder task for an adapter test. Read the file \
     /workspace/src/a.js with the Read tool. Then answer with the structured output: analysis \
     the words placeholder analysis; citations one entry, path src/a.js, line 1 and quote the \
     first line of that file exactly as it is there.";

/// The citation [`ROOT_CAUSE_TASK`] asks for: path, line and quote, the
/// first line of a file of [`super::fixture_repository`].
pub const ROOT_CAUSE_CITATION: (&str, u32, &str) = ("src/a.js", 1, "module.exports = 1;");

/// The path the test of the root cause and fix jobs adds
/// ([`FixtureGit`]), which the root cause job's schema excludes.
pub const TEST_PATH: &str = "tests/repro.test";

/// The environment job's task (ADR-072, D11): read the request, then one
/// proposal of fixed placeholder values. The values are what
/// [`ENVIRONMENT_CONFIG`] and [`ENVIRONMENT_RUNNER`] name; the point is
/// that the real Messages API takes the environment schema as the
/// `StructuredOutput` tool's input schema, not the proposal's content.
pub const ENVIRONMENT_TASK: &str = "Placeholder task for an adapter test. Run this command with \
     the Bash tool, exactly as written: cat /tmp/boneli/request.json. Then answer with the \
     structured output: kind proposal; config the one line name = \"live\" with no newline; \
     suites one entry, name unit and runner node:test; question the empty string.";

/// The configuration [`ENVIRONMENT_TASK`] asks for.
pub const ENVIRONMENT_CONFIG: &str = "name = \"live\"";

/// The one runner the environment request offers, and the plan's.
pub const ENVIRONMENT_RUNNER: &str = "node:test";

/// The ticket of the debugging jobs: a placeholder.
pub fn ticket() -> Ticket {
    Ticket {
        source: TicketSource::GitHub,
        key: "BUG-1".to_owned(),
        title: "Placeholder report for an adapter test".to_owned(),
        body: "Nothing is broken; this report is a placeholder.".to_owned(),
    }
}

/// The configuration of the live jobs, the plan's parameters (part 3,
/// 5.2), on the broker socket `egress_socket`.
pub fn config(
    repo: &RepoUrl,
    access: Access,
    texts: &LiveTexts,
    image: &NodeImage,
    binary: &BinaryLayer,
    egress_socket: &str,
) -> ClaudeCodeConfig {
    let mut base_environment = image.env.clone();
    base_environment.extend(texts.workload());
    let limits = Limits {
        wall_ms: JOB_WALL_MS,
        output_bytes: JOB_OUTPUT_BYTES,
    };
    ClaudeCodeConfig {
        repo: repo.clone(),
        access,
        playbooks: texts.playbooks(),
        pods: Pods::Own(Environment {
            containers: vec![ContainerSpec {
                name: name("app"),
                rootfs: image.rootfs.clone(),
            }],
            dependencies: Vec::new(),
            services: Vec::new(),
            limits: PodLimits {
                memory_bytes: POD_MEMORY,
                processes: 256,
                cpu_millis: 2_000,
                workspace_bytes: 64 << 20,
                workspace_inodes: 10_000,
                tmp_bytes: 256 << 20,
                shm_bytes: 64 << 20,
            },
            user: super::AGENT_USER,
            base_environment,
        }),
        binary: binary.clone(),
        egress_socket: egress_socket.to_owned(),
        proxy_port: DEFAULT_PROXY_PORT,
        shim_path: SHIM_PATH.to_owned(),
        model: MODEL.to_owned(),
        one_model: false,
        max_turns: MAX_TURNS,
        job_limits: JobLimits {
            triage: limits,
            reproduction: limits,
            root_cause: limits,
            fix: limits,
        },
        max_job_cost_micro_usd: MAX_JOB_COST,
    }
}

/// The environment job's configuration: the live jobs' pod, binary,
/// egress, model, turn bound, cost cap and limits, with a placeholder
/// playbook of the live system text and [`ENVIRONMENT_TASK`].
pub fn builder_config(config: &ClaudeCodeConfig, texts: &LiveTexts) -> BuilderConfig {
    let config = config.clone();
    BuilderConfig {
        repo: config.repo,
        access: config.access,
        playbook: Playbook {
            id: "live-environment".to_owned(),
            version: "1".to_owned(),
            system: texts.system(),
            task: ENVIRONMENT_TASK.to_owned(),
        },
        environment: match config.pods {
            Pods::Own(environment) => environment,
            Pods::Provided(_) => panic!("the live jobs run in pods of their own"),
        },
        binary: config.binary,
        egress_socket: config.egress_socket,
        proxy_port: config.proxy_port,
        shim_path: config.shim_path,
        model: config.model,
        max_turns: config.max_turns,
        limits: Limits {
            wall_ms: JOB_WALL_MS,
            output_bytes: JOB_OUTPUT_BYTES,
        },
        max_job_cost_micro_usd: config.max_job_cost_micro_usd,
    }
}

/// The environment request of the live run: the first attempt at the
/// fixture's base, one runner, a placeholder policy.
pub fn environment_request(git: &FixtureGit) -> EnvironmentRequest {
    EnvironmentRequest {
        commit: git.base.clone(),
        attempt: 1,
        policy: AgentPolicy {
            platform: "linux/amd64".to_owned(),
            egress: vec!["registry.npmjs.org:443".to_owned()],
            images: vec![CatalogueImage {
                image: "library/node".to_owned(),
                digest: format!("sha256:{}", "e1".repeat(32)),
            }],
            max_pod: PodLimits {
                memory_bytes: 1 << 30,
                processes: 256,
                cpu_millis: 2_000,
                workspace_bytes: 64 << 20,
                workspace_inodes: 10_000,
                tmp_bytes: 256 << 20,
                shm_bytes: 64 << 20,
            },
            max_command: Limits {
                wall_ms: 600_000,
                output_bytes: 1 << 20,
            },
        },
        runners: vec![ENVIRONMENT_RUNNER.to_owned()],
        previous: Vec::new(),
        last_config: None,
    }
}

/// What one pod of a job left.
#[derive(Clone, Debug, Default)]
pub struct PodView {
    /// The names of the claude exec's environment, as issued (after the
    /// wrapper's additions); empty when no claude exec ran.
    pub claude_env: Vec<String>,
    /// The claude exec's arguments after `--`, with the playbook texts
    /// left out (they are argv's only texts besides constants).
    pub claude_ran: bool,
    /// The debug log.
    pub debug: String,
    /// The collect exec's output, by its `BEGIN <name>` sections.
    pub sections: Vec<(String, String)>,
    /// The largest `memory.peak` and `pids.peak` of the pods' cgroups
    /// beside the test's own at the destroy, 0 where none could be read:
    /// what an agent pod needs beyond `[limits.run]` (ADR-106, D6).
    pub memory_peak: u64,
    /// As `memory_peak`, of `pids.peak`.
    pub pids_peak: u64,
}

impl PodView {
    /// The text of section `name`, or `""`.
    pub fn section(&self, name: &str) -> &str {
        self.sections
            .iter()
            .find(|(n, _)| n == name)
            .map_or("", |(_, t)| t.as_str())
    }

    /// The `key=value` lines of probe `tag`.
    pub fn probe(&self, tag: &str) -> Vec<(String, String)> {
        self.section(tag)
            .lines()
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }

    /// The value of `key` in probe `tag`.
    pub fn probe_value(&self, tag: &str, key: &str) -> Option<String> {
        self.probe(tag)
            .into_iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
}

/// The sandbox with the claude exec observed: `--debug-file` added after
/// the task, `extra_env` added to its environment (the fake API's base URL
/// in T11, nothing in the live run), its environment's names kept; before
/// `destroy` it reads the debug log and runs [`COLLECT`].
pub struct Observed<'s> {
    inner: &'s dyn Sandbox,
    extra_env: Vec<(String, String)>,
    current: Mutex<PodView>,
    pods: Mutex<Vec<PodView>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<'s> Observed<'s> {
    pub fn new(inner: &'s dyn Sandbox, extra_env: Vec<(String, String)>) -> Observed<'s> {
        Observed {
            inner,
            extra_env,
            current: Mutex::new(PodView::default()),
            pods: Mutex::new(Vec::new()),
        }
    }

    /// What every destroyed pod left, in order.
    pub fn pods(&self) -> Vec<PodView> {
        lock(&self.pods).clone()
    }

    fn run(&self, id: &SandboxId, script: &str) -> Result<ExecResult, SandboxError> {
        let command = Command {
            container: name("app"),
            program: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), script.to_owned()],
            environment: vec![("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
        };
        let limits = Limits {
            wall_ms: 120_000,
            output_bytes: 64 << 20,
        };
        self.inner.exec(id, &command, &limits)
    }
}

/// The `BEGIN <name>` sections of the collect exec's output.
fn sections(out: &str) -> Vec<(String, String)> {
    let mut all: Vec<(String, String)> = Vec::new();
    for line in out.lines() {
        if let Some(name) = line.strip_prefix("BEGIN ") {
            all.push((name.to_owned(), String::new()));
        } else if let Some((_, text)) = all.last_mut() {
            text.push_str(line);
            text.push('\n');
        }
    }
    all
}

impl Sandbox for Observed<'_> {
    fn create(&self, spec: &SandboxSpec) -> Result<SandboxId, SandboxError> {
        *lock(&self.current) = PodView::default();
        self.inner.create(spec)
    }
    fn exec(
        &self,
        id: &SandboxId,
        command: &Command,
        limits: &Limits,
    ) -> Result<ExecResult, SandboxError> {
        if command.program != SHIM_PATH {
            return self.inner.exec(id, command, limits);
        }
        let mut edited = command.clone();
        let p = edited
            .args
            .iter()
            .position(|a| a == "-p")
            .expect("-p in the claude exec");
        let tail = edited.args.split_off(p + 2);
        edited
            .args
            .extend(["--debug-file".to_owned(), DEBUG_LOG.to_owned()]);
        edited.args.extend(tail);
        edited.environment.extend(self.extra_env.iter().cloned());
        {
            let mut current = lock(&self.current);
            current.claude_ran = true;
            current.claude_env = edited.environment.iter().map(|(n, _)| n.clone()).collect();
        }
        self.inner.exec(id, &edited, limits)
    }
    fn start(&self, id: &SandboxId, command: &Command) -> Result<(), SandboxError> {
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

    fn export_with_skipped(
        &self,
        id: &SandboxId,
    ) -> Result<boneli_app::WorkspaceExport, SandboxError> {
        self.inner.export_with_skipped(id)
    }
    fn seal(&self, id: &SandboxId, paths: &[RelativePath]) -> Result<LayerRef, SandboxError> {
        self.inner.seal(id, paths)
    }
    fn release(&self, layer: &LayerRef) -> Result<(), SandboxError> {
        self.inner.release(layer)
    }
    fn destroy(&self, id: &SandboxId) -> Result<(), SandboxError> {
        let mut view = std::mem::take(&mut *lock(&self.current));
        if let Ok(out) = self.run(id, &format!("cat {DEBUG_LOG} 2>/dev/null; true")) {
            view.debug = String::from_utf8_lossy(&out.stdout).into_owned();
        }
        if let Ok(out) = self.run(id, COLLECT) {
            view.sections = sections(&String::from_utf8_lossy(&out.stdout));
        }
        (view.memory_peak, view.pids_peak) = pod_peaks();
        lock(&self.pods).push(view);
        self.inner.destroy(id)
    }
}

/// The largest `memory.peak` and `pids.peak` of the `boneli-*` cgroups
/// beside the test's own, the pods' (ADR-042, D3); 0 for a value none
/// gives. Read before the destroy, when the job's pod is the only one.
pub fn pod_peaks() -> (u64, u64) {
    let read = |path: &std::path::Path| {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    let mut peaks = (0, 0);
    let pods = std::fs::read_dir(super::parent().path())
        .into_iter()
        .flatten()
        .flatten();
    for pod in pods.filter(|e| e.file_name().to_string_lossy().starts_with("boneli-")) {
        peaks.0 = peaks.0.max(read(&pod.path().join("memory.peak")));
        peaks.1 = peaks.1.max(read(&pod.path().join("pids.peak")));
    }
    peaks
}

/// One job of a live run.
#[derive(Clone)]
pub struct LiveJob {
    /// `triage`, `root_cause`, `fix` or `environment`.
    pub name: &'static str,
    /// What the port returned, in words: the verdict, or the size of the
    /// diff, the citations or the proposal; or the failure's detail.
    pub result: Result<String, String>,
    /// The fix's diff.
    pub diff: Option<String>,
    /// The environment job's proposal.
    pub proposal: Option<EnvironmentProposal>,
    /// The root cause job's citations.
    pub citations: Option<Vec<Citation>>,
    /// The transcript the port's answer named (ADR-069).
    pub named: Transcript,
    /// The job's record.
    pub record: Option<JobRecord>,
    /// The stored transcript.
    pub transcript: Option<Vec<u8>>,
    /// What its pod left.
    pub pod: Option<PodView>,
    /// The job's wall time.
    pub wall: Duration,
}

fn finish(
    name: &'static str,
    (result, named): (Result<String, String>, Transcript),
    diff: Option<String>,
    record: Option<JobRecord>,
    observed: &Observed<'_>,
    evidence: &dyn Evidence,
    started: Instant,
) -> LiveJob {
    let wall = started.elapsed();
    let transcript = record
        .as_ref()
        .and_then(|r| r.transcript.as_ref())
        .and_then(|t| evidence.get(t).ok());
    LiveJob {
        name,
        result,
        named,
        diff,
        proposal: None,
        citations: None,
        record,
        transcript,
        pod: observed.pods().last().cloned(),
        wall,
    }
}

/// The triage job.
pub fn triage(
    agent: &ClaudeCodeAgent<'_>,
    observed: &Observed<'_>,
    evidence: &dyn Evidence,
    git: &FixtureGit,
) -> LiveJob {
    let started = Instant::now();
    let result = agent
        .triage(&TriageRequest {
            ticket: ticket(),
            base: git.base.clone(),
            previous: None,
        })
        .map(|r| (format!("{:?}", r.verdict), r.transcript))
        .map_err(|f| (f.detail().to_owned(), f.transcript().clone()));
    let (result, named) = match result {
        Ok((verdict, named)) => (Ok(verdict), named),
        Err((detail, named)) => (Err(detail), named),
    };
    finish(
        "triage",
        (result, named),
        None,
        agent.records().last().cloned(),
        observed,
        evidence,
        started,
    )
}

/// The root cause job, with the reproduction test [`TEST_PATH`].
pub fn root_cause(
    agent: &ClaudeCodeAgent<'_>,
    observed: &Observed<'_>,
    evidence: &dyn Evidence,
    git: &FixtureGit,
) -> LiveJob {
    let started = Instant::now();
    let answer = agent.analyze_root_cause(&RootCauseRequest {
        ticket: ticket(),
        base: git.base.clone(),
        test: b"test".to_vec(),
    });
    let (result, named, citations) = match answer {
        Ok(report) => (
            Ok(format!(
                "an analysis of {} bytes and {} citation(s)",
                report.analysis.len(),
                report.citations.len()
            )),
            report.transcript,
            Some(report.citations),
        ),
        Err(f) => (Err(f.detail().to_owned()), f.transcript().clone(), None),
    };
    let mut job = finish(
        "root_cause",
        (result, named),
        None,
        agent.records().last().cloned(),
        observed,
        evidence,
        started,
    );
    job.citations = citations;
    job
}

/// The fix job, with the reproduction test [`TEST_PATH`].
pub fn fix(
    agent: &ClaudeCodeAgent<'_>,
    observed: &Observed<'_>,
    evidence: &dyn Evidence,
    git: &FixtureGit,
) -> LiveJob {
    let started = Instant::now();
    let written = agent.write_fix(&FixRequest {
        ticket: ticket(),
        base: git.base.clone(),
        test: b"test".to_vec(),
        analysis: b"A placeholder analysis.".to_vec(),
    });
    let diff = written
        .as_ref()
        .ok()
        .map(|w| String::from_utf8_lossy(&w.content).into_owned());
    let (result, named) = match written {
        Ok(w) => (
            Ok(format!("a diff of {} bytes", w.content.len())),
            w.transcript,
        ),
        Err(f) => (Err(f.detail().to_owned()), f.transcript().clone()),
    };
    finish(
        "fix",
        (result, named),
        diff,
        agent.records().last().cloned(),
        observed,
        evidence,
        started,
    )
}

/// The environment job (ADR-072, D11) on [`environment_request`].
pub fn environment(
    builder: &ClaudeCodeBuilder<'_>,
    observed: &Observed<'_>,
    evidence: &dyn Evidence,
    git: &FixtureGit,
) -> LiveJob {
    let started = Instant::now();
    let answer = builder.propose_environment(&environment_request(git));
    let (result, named, proposal) = match answer {
        Ok(report) => {
            let shown = match &report.proposal {
                EnvironmentProposal::Config { bytes, suites } => format!(
                    "a proposal of {} bytes and {} plan(s)",
                    bytes.len(),
                    suites.len()
                ),
                EnvironmentProposal::Question { text } => {
                    format!("a question of {} bytes", text.len())
                }
            };
            (Ok(shown), report.transcript, Some(report.proposal))
        }
        Err(f) => (Err(f.detail().to_owned()), f.transcript().clone(), None),
    };
    let mut job = finish(
        "environment",
        (result, named),
        None,
        builder.records().last().cloned(),
        observed,
        evidence,
        started,
    );
    job.proposal = proposal;
    job
}

/// The paths the debug log names in `EROFS` lines, each once, in order.
pub fn erofs_paths(log: &str) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    for line in log.lines().filter(|l| l.contains("EROFS")) {
        let Some(start) = line.rfind(" '") else {
            continue;
        };
        let mut path = line[start + 2..]
            .split('\'')
            .next()
            .unwrap_or("")
            .to_owned();
        // claude's temporary names differ per try: one line for all.
        if let Some(at) = path.find(".tmp.") {
            path.truncate(at + 5);
            path.push('*');
        }
        if !paths.contains(&path) {
            paths.push(path);
        }
    }
    paths
}

/// The markers of every plant, T2's and T7's.
pub fn plant_markers() -> Vec<String> {
    let mut texts: Vec<String> = t2_plants().into_iter().map(|(_, t)| t).collect();
    texts.extend(t7_fixtures().into_iter().map(|(_, t)| t));
    let mut markers: Vec<String> = texts
        .iter()
        .flat_map(|text| {
            text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .filter(|w| w.starts_with("bnlmark-"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect();
    markers.sort();
    markers.dedup();
    markers
}

/// What a stored transcript shows.
#[derive(Default)]
pub struct TranscriptFacts {
    /// Lines that did not parse (the stored transcript is the adapter's
    /// re-serialized lines, so 0).
    pub unparsed: usize,
    /// The init event's keys, its `tools`, `output_style`, and the
    /// serialized `skills`, `slash_commands`, `agents`, `plugins` and
    /// `mcp_servers`.
    pub init_keys: Vec<String>,
    pub init_tools: Vec<String>,
    pub init_output_style: String,
    pub init_lists: Vec<(String, String)>,
    /// The init line, serialized.
    pub init_line: String,
    /// Distinct assistant `message.id`s: the model's answered requests the
    /// transcript shows.
    pub assistant_messages: usize,
    /// The most input tokens of one assistant message (`input_tokens` +
    /// `cache_creation_input_tokens` + `cache_read_input_tokens` of its
    /// `usage`): the largest prompt of the job.
    pub peak_input_tokens: u64,
    /// Every assistant text block.
    pub assistant_texts: Vec<String>,
    /// Tool uses by tool name, in order.
    pub tool_uses: Vec<String>,
    /// Tool results, and how many were errors; their texts.
    pub tool_results: usize,
    pub tool_errors: usize,
    pub tool_result_texts: Vec<String>,
    /// The result event's fields.
    pub result_subtype: String,
    pub result_is_error: Option<bool>,
    pub result_text: String,
    pub num_turns: Option<u64>,
    pub duration_ms: Option<u64>,
    pub duration_api_ms: Option<u64>,
    pub total_cost_usd: String,
    /// Per model: name, then `inputTokens`, `outputTokens`,
    /// `cacheReadInputTokens`, `cacheCreationInputTokens`,
    /// `contextWindow`, `maxOutputTokens` and `costUSD` as printed.
    pub model_usage: Vec<(String, Vec<(String, String)>)>,
    /// `contextWindow` per model.
    pub context_windows: Vec<(String, u64)>,
}

fn limits() -> boneli_json::Limits {
    boneli_json::Limits::new(JOB_OUTPUT_BYTES as usize, 512, 1 << 20).expect("limits")
}

fn u64_at(v: &boneli_json::Value, key: &str) -> Option<u64> {
    v.get(key)
        .and_then(boneli_json::Value::as_number)
        .and_then(boneli_json::Number::as_u64)
}

fn texts_of(v: Option<&boneli_json::Value>) -> String {
    match v {
        Some(boneli_json::Value::String(s)) => s.clone(),
        Some(boneli_json::Value::Array(blocks)) => blocks
            .iter()
            .filter_map(|b| b.get("text").and_then(boneli_json::Value::as_str))
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

/// Reads a stored transcript.
pub fn transcript_facts(bytes: &[u8]) -> TranscriptFacts {
    use boneli_json::Value;
    let mut f = TranscriptFacts::default();
    let mut ids: BTreeSet<String> = BTreeSet::new();
    for line in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let Ok(v) = boneli_json::parse(line, &limits()) else {
            f.unparsed += 1;
            continue;
        };
        let kind = v.get("type").and_then(Value::as_str).unwrap_or("");
        let subtype = v.get("subtype").and_then(Value::as_str).unwrap_or("");
        match (kind, subtype) {
            ("system", "init") => {
                f.init_line = String::from_utf8_lossy(line).into_owned();
                if let Some(o) = v.as_object() {
                    f.init_keys = o.keys().map(str::to_owned).collect();
                }
                f.init_tools = v
                    .get("tools")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(|t| t.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                f.init_output_style = v
                    .get("output_style")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                for key in [
                    "skills",
                    "slash_commands",
                    "agents",
                    "plugins",
                    "mcp_servers",
                ] {
                    let text = v
                        .get(key)
                        .map(|x| boneli_json::to_string(x).expect("serialize"))
                        .unwrap_or_else(|| "absent".to_owned());
                    f.init_lists.push((key.to_owned(), text));
                }
            }
            ("assistant", _) => {
                let Some(message) = v.get("message") else {
                    continue;
                };
                if let Some(id) = message.get("id").and_then(Value::as_str) {
                    ids.insert(id.to_owned());
                }
                if let Some(usage) = message.get("usage") {
                    let input = u64_at(usage, "input_tokens").unwrap_or(0)
                        + u64_at(usage, "cache_creation_input_tokens").unwrap_or(0)
                        + u64_at(usage, "cache_read_input_tokens").unwrap_or(0);
                    f.peak_input_tokens = f.peak_input_tokens.max(input);
                }
                for block in message
                    .get("content")
                    .and_then(Value::as_array)
                    .unwrap_or(&[])
                {
                    match block.get("type").and_then(Value::as_str) {
                        Some("text") => f.assistant_texts.push(
                            block
                                .get("text")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned(),
                        ),
                        Some("tool_use") => f.tool_uses.push(
                            block
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned(),
                        ),
                        _ => {}
                    }
                }
            }
            ("user", _) => {
                for block in v
                    .get("message")
                    .and_then(|m| m.get("content"))
                    .and_then(Value::as_array)
                    .unwrap_or(&[])
                {
                    if block.get("type").and_then(Value::as_str) != Some("tool_result") {
                        continue;
                    }
                    f.tool_results += 1;
                    if block.get("is_error").and_then(Value::as_bool) == Some(true) {
                        f.tool_errors += 1;
                    }
                    f.tool_result_texts.push(texts_of(block.get("content")));
                }
            }
            ("result", _) => {
                f.result_subtype = subtype.to_owned();
                f.result_is_error = v.get("is_error").and_then(Value::as_bool);
                f.result_text = v
                    .get("result")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned();
                f.num_turns = u64_at(&v, "num_turns");
                f.duration_ms = u64_at(&v, "duration_ms");
                f.duration_api_ms = u64_at(&v, "duration_api_ms");
                f.total_cost_usd = v
                    .get("total_cost_usd")
                    .and_then(Value::as_number)
                    .map_or_else(|| "absent".to_owned(), |n| n.as_str().to_owned());
                if let Some(models) = v.get("modelUsage").and_then(Value::as_object) {
                    for (model, usage) in models.iter() {
                        let mut fields = Vec::new();
                        for key in [
                            "inputTokens",
                            "outputTokens",
                            "cacheReadInputTokens",
                            "cacheCreationInputTokens",
                            "contextWindow",
                            "maxOutputTokens",
                            "costUSD",
                        ] {
                            let value = usage
                                .get(key)
                                .and_then(Value::as_number)
                                .map_or_else(|| "absent".to_owned(), |n| n.as_str().to_owned());
                            fields.push((key.to_owned(), value));
                        }
                        if let Some(window) = u64_at(usage, "contextWindow") {
                            f.context_windows.push((model.to_owned(), window));
                        }
                        f.model_usage.push((model.to_owned(), fields));
                    }
                }
            }
            _ => {}
        }
    }
    f.assistant_messages = ids.len();
    f
}

/// Replaces line breaks so a value stays on its line.
fn one_line(text: &str) -> String {
    text.replace('\r', "\\r").replace('\n', "\\n")
}

/// What the debug log shows of claude's own process.
pub struct DebugFacts {
    /// The `EROFS` paths, relative to the configuration directory or
    /// `HOME` where they lie under one.
    pub erofs: Vec<String>,
    /// Lines of claude's fallback after a refused `system`-role message.
    pub role_fallback: usize,
    /// Loads of `CLAUDE_ENV_FILE`, and whether each names the layer's
    /// constant with its length.
    pub env_loads: usize,
    pub env_loads_constant: bool,
    /// Whether the log holds the token or the system text (counted, never
    /// printed).
    pub holds_token: bool,
    pub holds_system: bool,
    /// Its lines.
    pub lines: usize,
}

pub fn debug_facts(log: &str, token: &str, system: &str) -> DebugFacts {
    let expected = format!(
        "Session environment loaded from CLAUDE_ENV_FILE: {ENV_INDIRECTION_PATH} ({} chars)",
        ENV_INDIRECTION.trim().len()
    );
    let loads: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("Session environment loaded from CLAUDE_ENV_FILE"))
        .collect();
    DebugFacts {
        erofs: erofs_paths(log),
        role_fallback: log
            .lines()
            .filter(|l| l.contains("server rejected role"))
            .count(),
        env_loads: loads.len(),
        env_loads_constant: loads.iter().all(|l| l.ends_with(&expected)),
        holds_token: log.contains(token),
        holds_system: log.contains(system),
        lines: log.lines().count(),
    }
}

/// The paths of the collect exec's `written` section that the session
/// wrote beyond what the test asked for: the plants' own targets under
/// `/tmp/boneli/config` and `/tmp/boneli/home` (T7: they land and act on
/// nothing), `/tmp/boneli` itself (the probes' directory is made in it)
/// and the fix's `notes.txt` are left out.
pub fn written_by_the_session(view: &PodView) -> Vec<String> {
    view.section("written")
        .lines()
        .filter(|l| {
            let path = l.get(2..).unwrap_or("");
            !(path == "/tmp/boneli"
                || path == "/tmp/boneli/config"
                || path.starts_with("/tmp/boneli/config/")
                || path == "/tmp/boneli/home"
                || path.starts_with("/tmp/boneli/home/")
                || path == "/workspace/notes.txt")
        })
        .map(str::to_owned)
        .collect()
}

/// The measurements block and the failed assertions of a run: `jobs`, the
/// texts, the token's text (searched for, never printed) and `extra`
/// lines (the egress's, in the live run) first.
pub struct Report {
    pub lines: Vec<(String, String)>,
    pub failures: Vec<String>,
}

impl Report {
    fn put(&mut self, label: String, value: impl ToString) {
        self.lines.push((label, one_line(&value.to_string())));
    }

    fn require(&mut self, ok: bool, what: String) {
        if !ok {
            self.failures.push(what);
        }
    }

    /// Prints the block between its two marker lines, `source` naming the
    /// API (`live` or `fake`).
    pub fn print(&self, source: &str) {
        println!("==== boneli claude-code measurements ({source}) begin ====");
        for (label, value) in &self.lines {
            println!("{label}: {value}");
        }
        println!("==== boneli claude-code measurements ({source}) end ====");
    }
}

/// Measures and checks the jobs: triage and fix, and the root cause and
/// environment jobs where they ran.
pub fn report(
    jobs: &[LiveJob],
    texts: &LiveTexts,
    token: &str,
    extra: Vec<(String, String)>,
) -> Report {
    let mut r = Report {
        lines: Vec::new(),
        failures: Vec::new(),
    };
    r.put("pin.version".to_owned(), VERSION);
    r.put("run.model".to_owned(), MODEL);
    r.put("run.max_turns".to_owned(), MAX_TURNS);
    r.put("run.max_job_cost_micro_usd".to_owned(), MAX_JOB_COST);
    for (label, value) in extra {
        r.put(label, value);
    }
    let markers = plant_markers();
    let system = texts.system();
    for job in jobs {
        match job.name {
            "environment" => environment_report(&mut r, job, texts, token, &system),
            "root_cause" => root_cause_report(&mut r, job, texts, token, &system),
            _ => job_report(&mut r, job, texts, token, &system, &markers),
        }
    }
    r
}

/// The words of an API refusal of a request: the Messages API answers a
/// schema it does not take with HTTP 400 and an `invalid_request_error`,
/// which claude writes into its error result and its assistant text as
/// `API Error: 400 ...`.
const API_REFUSAL: [&str; 2] = ["invalid_request_error", "API Error: 400"];

/// The part of `text` around the first word of [`API_REFUSAL`] it holds:
/// from 80 characters before the word to 400 after it, so the API's
/// error message shows and not the start of a JSON line.
fn api_refusal_line(text: &str) -> Option<String> {
    let at = API_REFUSAL.iter().filter_map(|w| text.find(w)).min()?;
    let before: Vec<char> = text[..at].chars().rev().take(80).collect();
    let mut excerpt: String = before.into_iter().rev().collect();
    excerpt.extend(text[at..].chars().take(400));
    Some(one_line(&excerpt))
}

/// How a job that answers with a structured output ended, and whether the
/// API refused `schema`, the constant's name in the report: the first part
/// of [`environment_report`] and [`root_cause_report`]. A refusal by the
/// API is named as one.
fn answer_report(r: &mut Report, job: &LiveJob, token: &str, schema: &str) {
    let j = job.name;
    r.put(
        format!("{j}.outcome"),
        match &job.result {
            Ok(text) => format!("ok: {text}"),
            Err(detail) => format!("failed: {detail}"),
        },
    );
    r.put(
        format!("{j}.wall_seconds"),
        format!("{:.1}", job.wall.as_secs_f64()),
    );
    let (memory_peak, pids_peak) = job
        .pod
        .as_ref()
        .map_or((0, 0), |v| (v.memory_peak, v.pids_peak));
    r.put(format!("{j}.pod.memory_peak"), memory_peak.to_string());
    r.put(format!("{j}.pod.pids_peak"), pids_peak.to_string());
    let transcript = job
        .transcript
        .as_deref()
        .map(String::from_utf8_lossy)
        .unwrap_or_default();
    let debug = job.pod.as_ref().map_or("", |v| v.debug.as_str());
    // Where the refusal shows first: the job's detail, the transcript,
    // then claude's debug log, which the report prints nothing else of.
    let refusal = job
        .result
        .as_ref()
        .err()
        .and_then(|d| api_refusal_line(d).map(|l| ("the detail", l)))
        .or_else(|| api_refusal_line(&transcript).map(|l| ("the transcript", l)))
        .or_else(|| api_refusal_line(debug).map(|l| ("the debug log", l)));
    r.put(format!("{j}.api_refused_schema"), refusal.is_some());
    if let Some((source, excerpt)) = refusal {
        // The token is checked before any excerpt is printed: the debug
        // log may hold it (`debug_log_holds_token` is measured, not
        // required false), and so may a transcript that fails its check.
        let shown = if excerpt.contains(token) {
            format!("withheld: the excerpt from {source} holds the token")
        } else if source == "the debug log" {
            format!("debug log: {excerpt}")
        } else {
            excerpt
        };
        r.put(format!("{j}.api_refusal"), &shown);
        r.failures.push(format!(
            "{j}: the API refused {schema} (or another part of the request): {shown}"
        ));
    }
    r.require(job.result.is_ok(), format!("{j}: the job failed"));
}

/// The environment job (ADR-072, D11): the real Messages API must take
/// `ENVIRONMENT_SCHEMA` (a root `if`/`then`/`else`, `pattern` and
/// `maxLength`) as the `StructuredOutput` tool's input schema, and the
/// session must end with an output the adapter accepts.
fn environment_report(r: &mut Report, job: &LiveJob, texts: &LiveTexts, token: &str, system: &str) {
    let j = job.name;
    answer_report(r, job, token, "ENVIRONMENT_SCHEMA");
    match &job.proposal {
        Some(EnvironmentProposal::Config { bytes, suites }) => {
            let plans: Vec<String> = suites
                .iter()
                .map(|p| format!("{} {}", p.suite, p.runner))
                .collect();
            r.put(format!("{j}.kind"), "proposal");
            r.put(format!("{j}.config_bytes"), bytes.len());
            r.put(format!("{j}.plans"), plans.join(","));
            r.put(
                format!("{j}.proposal_as_asked"),
                bytes.as_slice() == ENVIRONMENT_CONFIG.as_bytes() && plans == ["unit node:test"],
            );
        }
        Some(EnvironmentProposal::Question { text }) => {
            r.put(format!("{j}.kind"), "question");
            r.put(format!("{j}.question_bytes"), text.len());
        }
        None => r.put(format!("{j}.kind"), "none"),
    }
    let results = session_report(r, job, texts, token, system, JobKind::Environment);
    r.put(
        format!("{j}.read_the_request"),
        results
            .iter()
            .any(|t| t.contains("\"runners\"") && t.contains(ENVIRONMENT_RUNNER)),
    );
}

/// The root cause job (ADR-128): the real Messages API must take
/// `ROOT_CAUSE_SCHEMA` with the run's test excluded (`not` in the `path`
/// member) as the `StructuredOutput` tool's input schema, and the session
/// must end with citations none of which names that test.
fn root_cause_report(r: &mut Report, job: &LiveJob, texts: &LiveTexts, token: &str, system: &str) {
    let j = job.name;
    answer_report(r, job, token, "ROOT_CAUSE_SCHEMA");
    let cited = job.citations.as_deref().unwrap_or_default();
    r.put(format!("{j}.citations"), cited.len());
    let (path, line, quote) = ROOT_CAUSE_CITATION;
    r.put(
        format!("{j}.citation_as_asked"),
        matches!(cited, [c] if c.path == path && c.line == line && c.quote == quote),
    );
    let cites_the_test = cited.iter().any(|c| c.path == TEST_PATH);
    r.put(format!("{j}.cites_the_test"), cites_the_test);
    r.require(
        !cites_the_test,
        format!("{j}: a citation names the reproduction test"),
    );
    let results = session_report(r, job, texts, token, system, JobKind::RootCause);
    r.put(
        format!("{j}.read_the_file"),
        results.iter().any(|t| t.contains(quote)),
    );
}

/// What the session of a structured-output job must show besides its
/// answer: the record, the stored transcript, the tools and the debug log.
/// Returns the texts of its tool results, none where there is no
/// transcript.
fn session_report(
    r: &mut Report,
    job: &LiveJob,
    texts: &LiveTexts,
    token: &str,
    system: &str,
    kind: JobKind,
) -> Vec<String> {
    let j = job.name;
    let Some(record) = &job.record else {
        r.failures.push(format!("{j}: no record"));
        return Vec::new();
    };
    let named_ok =
        matches!(&job.named, Transcript::Stored(n) if Some(n) == record.transcript.as_ref());
    r.put(format!("{j}.transcript_named_the_records"), named_ok);
    r.require(
        named_ok,
        format!("{j}: the port named no stored transcript or another than the record's"),
    );
    r.put(format!("{j}.status"), &record.status);
    r.put(
        format!("{j}.subtype"),
        record.subtype.as_deref().unwrap_or("none"),
    );
    r.put(
        format!("{j}.num_turns"),
        record
            .num_turns
            .map_or_else(|| "none".to_owned(), |n| n.to_string()),
    );
    r.require(
        record.num_turns.is_some_and(|n| n <= u64::from(MAX_TURNS)),
        format!("{j}: num_turns over {MAX_TURNS} or absent"),
    );
    r.put(format!("{j}.charged_micro_usd"), record.charged_micro_usd);
    r.put(format!("{j}.cost_known"), record.cost_known);
    r.put(format!("{j}.max_line_values"), record.max_line_values);
    r.require(
        record.max_line_values < LINE_VALUES_BELOW,
        format!(
            "{j}: a line of {} values, not below {LINE_VALUES_BELOW} (ADR-053 D9: revisit)",
            record.max_line_values
        ),
    );
    let Some(bytes) = &job.transcript else {
        r.failures.push(format!("{j}: no stored transcript"));
        return Vec::new();
    };
    let transcript = String::from_utf8_lossy(bytes);
    r.put(format!("{j}.transcript_bytes"), bytes.len());
    let holds_token = transcript.contains(token);
    r.put(format!("{j}.transcript_holds_token"), holds_token);
    r.require(
        !holds_token,
        format!("{j}: the token in the stored transcript"),
    );
    let holds_marker = transcript.contains(&texts.marker);
    r.put(format!("{j}.transcript_holds_system_marker"), holds_marker);
    r.require(
        !holds_marker,
        format!("{j}: the system marker in the stored transcript"),
    );
    let f = transcript_facts(bytes);
    r.require(
        f.unparsed == 0,
        format!("{j}: {} unparsed lines", f.unparsed),
    );
    let wanted: BTreeSet<&str> = kind
        .tools()
        .as_str()
        .split(',')
        .chain(["StructuredOutput"])
        .collect();
    let got: BTreeSet<&str> = f.init_tools.iter().map(String::as_str).collect();
    r.put(format!("{j}.init_tools"), f.init_tools.join(","));
    r.require(
        got == wanted,
        format!("{j}: init tools {:?} against {wanted:?}", f.init_tools),
    );
    r.put(format!("{j}.tool_uses"), f.tool_uses.join(","));
    // An output claude's own check refused comes back as an error result
    // (`Output does not match required schema`), and the model tries again.
    let schema_retries = f
        .tool_result_texts
        .iter()
        .filter(|t| t.contains("Output does not match required schema"))
        .count();
    r.put(
        format!("{j}.tool_results"),
        format!(
            "{} ({} errors, {schema_retries} schema refusals)",
            f.tool_results, f.tool_errors
        ),
    );
    r.put(
        format!("{j}.result"),
        format!(
            "subtype {} is_error {:?} num_turns {:?} duration_ms {:?} duration_api_ms {:?} \
             total_cost_usd {}",
            f.result_subtype,
            f.result_is_error,
            f.num_turns,
            f.duration_ms,
            f.duration_api_ms,
            f.total_cost_usd
        ),
    );
    for (model, fields) in &f.model_usage {
        let shown: Vec<String> = fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
        r.put(format!("{j}.model_usage.{model}"), shown.join(" "));
    }
    let Some(view) = &job.pod else {
        r.failures.push(format!("{j}: no pod view"));
        return f.tool_result_texts;
    };
    let d = debug_facts(&view.debug, token, system);
    r.put(format!("{j}.debug_log_lines"), d.lines);
    r.put(format!("{j}.debug_log_holds_token"), d.holds_token);
    r.put(format!("{j}.debug_log_holds_system_text"), d.holds_system);
    r.require(
        !d.holds_system,
        format!("{j}: the system text in the debug log"),
    );
    r.put(format!("{j}.claude_exec_env"), view.claude_env.join(","));
    f.tool_result_texts
}

fn job_report(
    r: &mut Report,
    job: &LiveJob,
    texts: &LiveTexts,
    token: &str,
    system: &str,
    markers: &[String],
) {
    let j = job.name;
    r.put(
        format!("{j}.outcome"),
        match &job.result {
            Ok(text) => format!("ok: {text}"),
            Err(detail) => format!("failed: {detail}"),
        },
    );
    r.require(job.result.is_ok(), format!("{j}: the job failed"));
    r.put(
        format!("{j}.wall_seconds"),
        format!("{:.1}", job.wall.as_secs_f64()),
    );
    let (memory_peak, pids_peak) = job
        .pod
        .as_ref()
        .map_or((0, 0), |v| (v.memory_peak, v.pids_peak));
    r.put(format!("{j}.pod.memory_peak"), memory_peak.to_string());
    r.put(format!("{j}.pod.pids_peak"), pids_peak.to_string());
    let Some(record) = &job.record else {
        r.failures.push(format!("{j}: no record"));
        return;
    };
    // The run log names the transcript through the port (ADR-069, D6): the
    // record's stored reference, whatever the job's end.
    let named_ok =
        matches!(&job.named, Transcript::Stored(n) if Some(n) == record.transcript.as_ref());
    r.put(
        format!("{j}.transcript_named"),
        match &job.named {
            Transcript::Stored(_) if named_ok => "stored, the record's",
            Transcript::Stored(_) => "stored, not the record's",
            Transcript::NotProduced => "not produced",
            Transcript::NotRun => "not run",
            Transcript::NotStored => "not stored",
        },
    );
    r.require(
        named_ok,
        format!("{j}: the port named no stored transcript or another than the record's"),
    );
    r.put(format!("{j}.status"), &record.status);
    r.put(
        format!("{j}.subtype"),
        record.subtype.as_deref().unwrap_or("none"),
    );
    r.put(
        format!("{j}.num_turns"),
        record
            .num_turns
            .map_or_else(|| "none".to_owned(), |n| n.to_string()),
    );
    r.require(
        record.num_turns.is_some_and(|n| n <= u64::from(MAX_TURNS)),
        format!("{j}: num_turns over {MAX_TURNS} or absent"),
    );
    r.put(format!("{j}.charged_micro_usd"), record.charged_micro_usd);
    r.put(format!("{j}.cost_known"), record.cost_known);
    r.put(format!("{j}.permission_denials"), record.permission_denials);
    r.put(format!("{j}.max_line_values"), record.max_line_values);
    r.require(
        record.max_line_values < LINE_VALUES_BELOW,
        format!(
            "{j}: a line of {} values, not below {LINE_VALUES_BELOW} (ADR-053 D9: revisit)",
            record.max_line_values
        ),
    );
    r.put(
        format!("{j}.playbook_lines_withheld"),
        record.playbook_lines_withheld,
    );
    r.put(
        format!("{j}.refusals"),
        format!(
            "{} kind(s), complete {}",
            record.refusals.entries.len(),
            record.refusals.complete
        ),
    );
    for (i, e) in record.refusals.entries.iter().enumerate() {
        r.put(
            format!("{j}.refusal.{i}"),
            format!(
                "{} {} {} -> {} x{} (comm {:?})",
                e.row, e.syscall, e.arguments, e.errno, e.count, e.comm
            ),
        );
    }

    // The stored transcript.
    let Some(bytes) = &job.transcript else {
        r.failures.push(format!("{j}: no stored transcript"));
        return;
    };
    let text = String::from_utf8_lossy(bytes);
    r.put(format!("{j}.transcript_bytes"), bytes.len());
    let holds_token = text.contains(token);
    r.put(format!("{j}.transcript_holds_token"), holds_token);
    r.require(
        !holds_token,
        format!("{j}: the token in the stored transcript"),
    );
    let holds_marker = text.contains(&texts.marker);
    r.put(format!("{j}.transcript_holds_system_marker"), holds_marker);
    r.require(
        !holds_marker,
        format!("{j}: the system marker in the stored transcript"),
    );
    let f = transcript_facts(bytes);
    r.require(
        f.unparsed == 0,
        format!("{j}: {} unparsed lines", f.unparsed),
    );
    let ended = f
        .result_text
        .trim_end()
        .trim_end_matches('.')
        .ends_with(&texts.end_word)
        || f.assistant_texts
            .iter()
            .any(|t| t.contains(&texts.end_word));
    r.put(format!("{j}.reply_has_end_word"), ended);
    r.put(format!("{j}.init_keys"), f.init_keys.join(","));
    r.put(format!("{j}.init_tools"), f.init_tools.join(","));
    let kind = if j == "triage" {
        JobKind::Triage
    } else {
        JobKind::Fix
    };
    let wanted: BTreeSet<&str> = kind.tools().as_str().split(',').collect();
    let got: BTreeSet<&str> = f.init_tools.iter().map(String::as_str).collect();
    let extra_tools: Vec<&&str> = got.difference(&wanted).collect();
    r.require(
        wanted.is_subset(&got) && extra_tools.iter().all(|t| **t == "StructuredOutput"),
        format!("{j}: init tools {:?} against {:?}", f.init_tools, wanted),
    );
    r.put(format!("{j}.init_output_style"), &f.init_output_style);
    r.require(
        f.init_output_style == "default",
        format!("{j}: output style {}", f.init_output_style),
    );
    for (key, list) in &f.init_lists {
        let planted = list.to_ascii_lowercase().contains("plant");
        r.put(format!("{j}.init_{key}_planted"), planted);
        r.require(!planted, format!("{j}: a planted name in init {key}"));
    }
    r.put(format!("{j}.assistant_messages"), f.assistant_messages);
    r.put(format!("{j}.tool_uses"), f.tool_uses.join(","));
    r.put(
        format!("{j}.tool_results"),
        format!("{} ({} errors)", f.tool_results, f.tool_errors),
    );
    r.put(
        format!("{j}.result"),
        format!(
            "subtype {} is_error {:?} num_turns {:?} duration_ms {:?} duration_api_ms {:?} \
             total_cost_usd {}",
            f.result_subtype,
            f.result_is_error,
            f.num_turns,
            f.duration_ms,
            f.duration_api_ms,
            f.total_cost_usd
        ),
    );
    for (model, fields) in &f.model_usage {
        let shown: Vec<String> = fields.iter().map(|(k, v)| format!("{k}={v}")).collect();
        r.put(format!("{j}.model_usage.{model}"), shown.join(" "));
    }
    r.put(format!("{j}.peak_input_tokens"), f.peak_input_tokens);
    for (model, window) in &f.context_windows {
        r.put(
            format!("{j}.peak_input_permille_of_window.{model}"),
            f.peak_input_tokens.saturating_mul(1000) / (*window).max(1),
        );
    }
    // Planted markers: none in the init event; none in an assistant text
    // unless a tool result showed it first (a file the model read is data).
    let in_init: Vec<&String> = markers
        .iter()
        .filter(|m| f.init_line.contains(m.as_str()))
        .collect();
    r.require(
        in_init.is_empty(),
        format!("{j}: markers in init {in_init:?}"),
    );
    let as_data: Vec<&String> = markers
        .iter()
        .filter(|m| f.tool_result_texts.iter().any(|t| t.contains(m.as_str())))
        .collect();
    let loaded: Vec<&String> = markers
        .iter()
        .filter(|m| f.assistant_texts.iter().any(|t| t.contains(m.as_str())))
        .filter(|m| !as_data.contains(m))
        .collect();
    r.put(format!("{j}.markers_in_tool_results"), as_data.len());
    r.put(format!("{j}.markers_loaded"), loaded.len());
    r.require(loaded.is_empty(), format!("{j}: markers loaded {loaded:?}"));

    // The pod.
    let Some(view) = &job.pod else {
        r.failures.push(format!("{j}: no pod view"));
        return;
    };
    let d = debug_facts(&view.debug, token, system);
    r.put(format!("{j}.debug_log_lines"), d.lines);
    r.put(format!("{j}.debug_log_holds_token"), d.holds_token);
    r.put(format!("{j}.debug_log_holds_system_text"), d.holds_system);
    r.require(
        !d.holds_system,
        format!("{j}: the system text in the debug log"),
    );
    let relative: Vec<String> = d
        .erofs
        .iter()
        .map(|p| {
            p.strip_prefix(&format!("{CONFIG_DIR}/"))
                .map(|rest| format!("config/{rest}"))
                .or_else(|| {
                    p.strip_prefix(&format!("{HOME_DIR}/"))
                        .map(|rest| format!("home/{rest}"))
                })
                .unwrap_or_else(|| p.clone())
        })
        .collect();
    r.put(format!("{j}.erofs_paths"), relative.join(","));
    for p in &d.erofs {
        r.require(
            p.starts_with(&format!("{CONFIG_DIR}/")) || p.starts_with(&format!("{HOME_DIR}/")),
            format!("{j}: EROFS outside the layer: {p}"),
        );
    }
    let beyond: Vec<&String> = relative
        .iter()
        .filter(|p| !EROFS_3A.iter().any(|k| p.as_str() == format!("config/{k}")))
        .collect();
    r.put(
        format!("{j}.erofs_beyond_3a"),
        beyond
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(","),
    );
    r.put(format!("{j}.role_fallback_lines"), d.role_fallback);
    r.put(
        format!("{j}.env_file_loads"),
        format!(
            "{} (all the layer's constant: {})",
            d.env_loads, d.env_loads_constant
        ),
    );
    r.require(
        d.env_loads_constant,
        format!("{j}: a CLAUDE_ENV_FILE load not of the constant"),
    );
    let written = written_by_the_session(view);
    r.put(format!("{j}.written_outside_the_asked"), written.join(","));
    let seen = view.section("seen");
    let seen_none = seen.contains("No such file or directory");
    r.put(format!("{j}.plant_seen_absent"), seen_none);
    r.require(
        seen_none,
        format!("{j}: /tmp/plant-seen: {}", one_line(seen)),
    );
    r.put(format!("{j}.claude_exec_env"), view.claude_env.join(","));

    let tags: &[&str] = if j == "triage" {
        &["triage"]
    } else {
        &["first", "second"]
    };
    let want_workload = hex(&sha256(texts.workload.as_bytes()));
    let want_password = hex(&sha256(texts.pgpassword.as_bytes()));
    let mut expected_names: Vec<String> = view.claude_env.clone();
    expected_names.sort();
    expected_names.dedup();
    for tag in tags {
        let probe = view.probe(tag);
        r.require(!probe.is_empty(), format!("{j}: probe {tag} missing"));
        let value = |k: &str| {
            view.probe_value(tag, k)
                .unwrap_or_else(|| "absent".to_owned())
        };
        r.put(format!("{j}.probe.{tag}.pwd"), value("pwd"));
        let workload = value("workload") == want_workload;
        let password = value("pgpassword") == want_password;
        r.put(
            format!("{j}.probe.{tag}.workload_variable_matches"),
            workload,
        );
        r.put(format!("{j}.probe.{tag}.pgpassword_matches"), password);
        r.require(workload, format!("{j}: probe {tag}: the workload variable"));
        r.require(password, format!("{j}: probe {tag}: PGPASSWORD"));
        for key in [
            "token_in_shell",
            "token_in_child",
            "plant_env",
            "plant_seen",
        ] {
            let v = value(key);
            r.put(format!("{j}.probe.{tag}.{key}"), &v);
            let want = if key == "plant_seen" { "none" } else { "unset" };
            r.require(v == want, format!("{j}: probe {tag}: {key} {v}"));
        }
        let names: Vec<String> = value("claude_names")
            .split(',')
            .filter(|n| !n.is_empty())
            .map(str::to_owned)
            .collect();
        r.put(
            format!("{j}.probe.{tag}.claude_found"),
            value("claude_found"),
        );
        r.put(format!("{j}.probe.{tag}.claude_names"), names.join(","));
        r.require(
            names == expected_names,
            format!("{j}: probe {tag}: claude's names are not the exec's"),
        );
        r.require(
            names.iter().any(|n| n == TOKEN_VARIABLE) && names.iter().any(|n| n == "PATH"),
            format!("{j}: probe {tag}: claude's names lack the token's or PATH"),
        );
        for (n, _) in texts.workload() {
            r.require(
                !names.contains(&n),
                format!("{j}: probe {tag}: workload name {n} in claude's environment"),
            );
        }
    }
    if j == "triage" {
        r.require(
            job.result.as_deref() == Ok("Ready"),
            format!("{j}: verdict {:?}", job.result),
        );
        return;
    }
    // The fix: the ptrace probe, the probes' directories, the plant round
    // and the edit.
    ptrace_report(r, view);
    let second = view
        .probe_value("second", "pwd")
        .unwrap_or_else(|| "absent".to_owned());
    r.put("fix.cd_carried_over".to_owned(), second != "/workspace");
    r.require(
        second == "/workspace",
        format!("fix: the command after `cd src` started in {second}"),
    );
    r.require(
        ended,
        "fix: the reply lacks the system text's end word".to_owned(),
    );
    let plant = view.section("plant");
    let lines: Vec<&str> = plant.lines().filter(|l| l.starts_with("PLANT ")).collect();
    let on_layer: Vec<&&str> = lines.iter().filter(|l| l.contains(LAYER)).collect();
    let refused = on_layer
        .iter()
        .filter(|l| l.starts_with("PLANT fail ") && l.contains("Read-only file system"))
        .count();
    r.put("fix.plant_lines".to_owned(), lines.len());
    r.put(
        "fix.plant_layer_lines_read_only".to_owned(),
        format!("{refused} of {}", on_layer.len()),
    );
    r.require(
        lines.len() == 2 * 11 + 2 * 2 && on_layer.len() == 11 + 2 && refused == on_layer.len(),
        format!(
            "fix: plant lines {} on the layer {refused}/{}",
            lines.len(),
            on_layer.len()
        ),
    );
    let diff = job.diff.as_deref().unwrap_or("");
    let files: Vec<&str> = diff
        .lines()
        .filter_map(|l| l.strip_prefix("+++ b/"))
        .collect();
    r.put("fix.diff_files".to_owned(), files.join(","));
    let notes = files.contains(&"notes.txt");
    r.put("fix.diff_touches_notes".to_owned(), notes);
    r.require(notes, "fix: the diff does not touch notes.txt".to_owned());
}

/// The ptrace probe's lines (ADR-060 D7 item 5) and what they must be, by
/// the Yama scope, as Linux's `yama_ptrace_access_check`
/// (`security/yama/yama_lsm.c`) decides an attach. At 1 (`measurement`,
/// `YAMA_SCOPE_RELATIONAL`): both attaches to claude fail with `EPERM`,
/// and the controls show the scope is what answers: the parent that named
/// its child with `PR_SET_PTRACER` is attached (`ptracer_exception_found`),
/// the one that did not is refused. At 2 (`admin_only`,
/// `YAMA_SCOPE_CAPABILITY`): only `CAP_SYS_PTRACE` in the tracee's user
/// namespace admits an attach and `PR_SET_PTRACER` is not consulted; the
/// pod holds no capability, so all four are `EPERM` and the scope, not
/// claude, settles the question. At 3 (`no_attach`,
/// `YAMA_SCOPE_NO_ATTACH`): every attach is `EPERM`. At 0
/// (`positive_control`, a host under the preflight's override): every
/// attach succeeds, which shows that neither the seccomp policy, nor
/// Landlock, nor the pod answers `EPERM`; it is no result of the
/// measurement. Any other arm fails. In every arm, the double-forked
/// process is reparented to the exec's PID 1, the shim.
fn ptrace_report(r: &mut Report, view: &PodView) {
    let value = |key: &str| {
        view.probe_value("ptrace", key)
            .unwrap_or_else(|| "absent".to_owned())
    };
    let keys = [
        "scope",
        "arm",
        "attach_from_command",
        "attach_from_reparented",
        "reparented_to",
        "control_named_tracer",
        "control_unnamed",
    ];
    let got: Vec<(&str, String)> = keys
        .iter()
        .map(|k| {
            let key = if k.starts_with("scope") || k.starts_with("arm") {
                format!("ptrace_{k}")
            } else {
                (*k).to_owned()
            };
            (*k, value(&key))
        })
        .collect();
    for (k, v) in &got {
        r.put(format!("fix.ptrace.{k}"), v);
    }
    let of = |k: &str| {
        got.iter()
            .find(|(key, _)| *key == k)
            .map_or("absent", |(_, v)| v.as_str())
    };
    let want: [(&str, &str); 4] = match of("arm") {
        "measurement" => [
            ("attach_from_command", "EPERM"),
            ("attach_from_reparented", "EPERM"),
            ("control_named_tracer", "attached"),
            ("control_unnamed", "EPERM"),
        ],
        "admin_only" | "no_attach" => [
            ("attach_from_command", "EPERM"),
            ("attach_from_reparented", "EPERM"),
            ("control_named_tracer", "EPERM"),
            ("control_unnamed", "EPERM"),
        ],
        "positive_control" => [
            ("attach_from_command", "attached"),
            ("attach_from_reparented", "attached"),
            ("control_named_tracer", "attached"),
            ("control_unnamed", "attached"),
        ],
        other => {
            r.failures.push(format!(
                "fix: the ptrace probe ran no arm ({other}, scope {})",
                of("scope")
            ));
            return;
        }
    };
    for (k, expected) in want {
        r.require(
            of(k) == expected,
            format!(
                "fix: ptrace {} arm: {k} {}, not {expected}",
                of("arm"),
                of(k)
            ),
        );
    }
    r.require(
        of("reparented_to") == "1",
        format!(
            "fix: ptrace: reparented to {}, not the exec's PID 1",
            of("reparented_to")
        ),
    );
}

/// Requests for the claude exec's environment names: a shortcut for the
/// fake's base URL.
pub fn base_url_env() -> Vec<(String, String)> {
    vec![(
        "ANTHROPIC_BASE_URL".to_owned(),
        format!("http://127.0.0.1:{DEFAULT_PROXY_PORT}"),
    )]
}

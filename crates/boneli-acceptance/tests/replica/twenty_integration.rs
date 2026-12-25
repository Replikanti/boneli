//! What Twenty's integration suite needs in a real `Verify` pod (#292,
//! ADR-125): the measurement behind the decision that a suite may declare
//! the files of its baseline. The suite's PostgreSQL is the pod's one
//! declared, locked server; Redis and ClickHouse are started by the
//! suite's own command, fresh in each run
//! (`fixtures/replica-twenty-integration.toml`).
//!
//! `BONELI_TWENTY_MEASURE` names what one job measures. The test fails
//! without it: it is a measurement, not an acceptance, and
//! `oci-acceptance` skips it by name.
//!
//! - `servers`: whether Redis and ClickHouse start under the sandbox's
//!   syscall policy as the pod's user, which calls it refuses them, and
//!   what they hold, in a pod of the suite's own limits with none of
//!   Twenty in it; and that a run sees nothing of an earlier one and a
//!   dead server is never green.
//! - `small`: five files, in the worker with a cold and a warm transform
//!   cache and in band, then the same suite through the port; and what the
//!   preload makes of the run's addresses.
//! - `shard`, with `BONELI_TWENTY_PART` = `i/n`: every n-th file of the
//!   suite, in the three ways of `small`.
//! - `lint`: the code checks beside the idle, locked PostgreSQL.
//! - `part`: the files of `fixtures/twenty-integration-part.txt`, three
//!   baselines in each of two pods, as a gate runs them.
//! - `choose`, with `BONELI_TWENTY_LOGS` = a folder of the shards' logs, as
//!   `x86_64` and `arm64`: writes that list by `twenty_part.rs`. It needs
//!   no host and is run by hand when the pin moves.
//!
//! Twenty's own output is never printed (ADR-077, D7): a path, a time and
//! counts for an unmarked file, a count for the marked ones. An error, an
//! output or a report becomes a line only through [`Out::measuring`] and
//! the functions here that keep numbers and words of a fixed list.

use std::collections::{BTreeMap, BTreeSet};
use std::env::VarError;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use boneli_app::{
    CaseOutcome, Command, ExecResult, ExitStatus, FaultOrigin, Limits, Phase, Refusals,
    RelativePath, Replica, ReplicaError, ReplicaPodId, Sandbox, SandboxError, Selection,
    TestReport,
};
use boneli_domain::RunId;
use boneli_replica_toml::artifact::ArtifactTimeouts;
use boneli_replica_toml::config::Suite;
use boneli_replica_toml::template::Values;
use boneli_replica_toml::{LoadPolicy, ReplicaPods, load};

use super::driver::{self, Seen, Shipped, exec_in, pod_cgroups, sh_in_pod, shipped_text};
use super::redact::{Out, codes};
use super::twenty_checks::{Memory, sampled};
use super::twenty_part;
use super::{
    Held, Pods, Scratch, image_store, linux_sandbox, operator, parts, platform, shim_copy,
};

/// The variable that names what a job measures.
const MODE: &str = "BONELI_TWENTY_MEASURE";

/// What it takes, as [`measure`] reads it.
const MODES: &str = "servers, small, shard, lint, part or choose";

/// The run pods' `/tmp`: the shipped 1 GiB holds jest's cache and the
/// report of the unit suite; the integration suite adds the servers' data
/// directories and a second transform cache. Assumed: the measurement read
/// `/tmp` only after an open, when it is empty, never during or after a run.
const RUN_TMP: (&str, &str) = ("tmp_bytes = 1073741824", "tmp_bytes = 4294967296");

/// The wrapper every command of the suite runs under.
const SERVICES: &str = "/workspace/boneli-tools/node_modules/boneli-services.sh";

/// The run's own servers, as the suite names them.
const REDIS_URL: &str = "redis://127.0.0.1:6379";
const CLICKHOUSE_URL: &str = "http://default@127.0.0.1:8123/twenty";

/// The wrapper's exit when a server or a migration fails.
const NO_SERVER: ExitStatus = ExitStatus::Code(70);

fn read(out: &Out, path: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    out.must(fs::read_to_string(&path), &path.display().to_string())
}

fn shipped(out: &Out) -> String {
    read(out, "../../replicas/twenty.toml")
}

fn addition(out: &Out) -> String {
    read(out, "fixtures/replica-twenty-integration.toml")
}

/// `text` with the one occurrence of `from` replaced.
fn once(out: &Out, text: &str, (from, to): (&str, &str)) -> String {
    out.check(text.matches(from).count() == 1, || {
        format!(
            "{from:?} occurs {} times, not once",
            text.matches(from).count()
        )
    });
    text.replacen(from, to, 1)
}

/// The part of `text` between two markers, each found once.
fn between<'a>(out: &Out, text: &'a str, from: &str, to: &str) -> &'a str {
    let at = |mark: &str| {
        out.check(text.matches(mark).count() == 1, || {
            format!("the marker {mark:?} is not there once")
        });
        text.find(mark).unwrap_or(0)
    };
    let (start, end) = (at(from) + from.len(), at(to));
    out.some(text.get(start..end), "the markers are in order")
}

/// A configuration of the servers alone: Twenty's image and pod limits,
/// the two artifacts and the steps that place them, and one suite the
/// format asks for and nothing runs.
fn servers_config(out: &Out) -> String {
    let shipped = shipped(out);
    let addition = addition(out);
    let head = out.some(shipped.split("\n[prepare]\n").next(), "the head");
    let head = once(out, head, RUN_TMP);
    let servers = between(out, &addition, "# servers:begin\n", "# servers:end\n");
    format!(
        r#"{head}
[prepare]
egress = []
egress_port = 61000

[[prepare.step]]
container = "app"
run = ["/bin/mkdir", "-p", "/workspace/boneli-tools/node_modules", "/tmp/home"]
wall_ms = 60000
output_bytes = 65536
environment = {{}}

{servers}
[prepare.seal]
paths = ["boneli-tools"]

[tests]
junit = "/tmp/junit.xml"
report_bytes = 1048576
failure_exit = 1
runner_paths = []

[[tests.suite]]
name = "none"
suffixes = [".none"]
baseline = ["/bin/false", "{{junit}}"]
single = ["/bin/false", "{{junit}}", "{{test_file}}", "{{test_name_pattern}}"]
wall_ms = 60000
output_bytes = 65536
min_passed = 1
environment = {{}}
"#
    )
}

/// One command under the wrapper in the pod's first container.
struct Run {
    got: ExecResult,
    memory: Memory,
    seconds: f64,
}

impl Run {
    fn printed(&self) -> String {
        String::from_utf8_lossy(&self.got.stdout).trim().to_owned()
    }

    fn errors(&self) -> String {
        String::from_utf8_lossy(&self.got.stderr).trim().to_owned()
    }

    /// Its exit, its time, what the pod held and what it was refused; its
    /// error output as our own lines and counts.
    fn say(&self, out: &Out, what: &str) {
        out.say(format!(
            "{what}: {:?} in {:.1} s; the pod held {} B at most, {} B of it unreclaimable \
             ({} samples); events {:?}; throttled {}",
            self.got.status,
            self.seconds,
            self.memory.current,
            self.memory.unreclaimable,
            self.memory.samples,
            self.memory.events,
            self.got.throttled
        ));
        for line in own_lines(&self.got.stderr) {
            out.say(format!("  {line}"));
        }
        if !self.got.stderr.is_empty() {
            out.say(format!("  stderr: {}", codes(&self.errors())));
        }
        let refusals = &self.got.refusals;
        if !refusals.complete {
            out.say("  the refusals' record is incomplete");
        }
        for r in &refusals.entries {
            out.say(format!(
                "  refused {} x {} ({}) {} by {:?} [{}]",
                r.count, r.syscall, r.arguments, r.errno, r.comm, r.row
            ));
        }
    }
}

/// The servers' pod, whose output holds nothing of Twenty.
struct Servers<'a, S: Sandbox> {
    out: &'a Out,
    pods: &'a ReplicaPods<
        boneli_oci::OciImageStore,
        S,
        boneli_data_postgres::PostgresData<boneli_sandbox_linux::LinuxSandbox>,
    >,
    pod: ReplicaPodId,
    /// What did not hold: the test fails with all of it at the end, so one
    /// job measures everything.
    failed: std::cell::RefCell<Vec<String>>,
}

impl<S: Sandbox> Servers<'_, S> {
    /// `script` under `sh`, as it is or under the wrapper, and a line with
    /// its exit, its time, what the pod held and what it was refused.
    fn run(&self, what: &str, clickhouse: bool, script: &str) -> Run {
        let out = self.out;
        let id = out.must_replica(self.pods.sandbox(&self.pod), "the pod's sandbox");
        let mut environment = vec![
            ("PATH", "/usr/local/bin:/usr/bin:/bin"),
            ("HOME", "/tmp/home"),
            ("TZ", "UTC"),
            ("REDIS_URL", REDIS_URL),
        ];
        if clickhouse {
            environment.push(("CLICKHOUSE_URL", CLICKHOUSE_URL));
        }
        let started = Instant::now();
        let (got, memory) = sampled(|| {
            self.pods.sandbox_port().exec(
                &id,
                &Command {
                    container: crate::name("app"),
                    program: "/bin/sh".to_owned(),
                    args: vec!["-c".to_owned(), script.to_owned()],
                    environment: environment
                        .into_iter()
                        .map(|(k, v)| (k.to_owned(), v.to_owned()))
                        .collect(),
                },
                &Limits {
                    wall_ms: 180_000,
                    output_bytes: 1 << 20,
                },
            )
        });
        let run = Run {
            got: out.must(got, what),
            memory,
            seconds: started.elapsed().as_secs_f64(),
        };
        run.say(out, what);
        run
    }

    fn holds(&self, holds: bool, text: impl FnOnce() -> String) {
        if !holds {
            let text = text();
            self.out.say(format!("NOT AS WANTED: {text}"));
            self.failed.borrow_mut().push(text);
        }
    }

    fn wants(&self, what: &str, run: &Run, status: ExitStatus) {
        self.holds(run.got.status == status, || {
            format!(
                "{what}: {:?}, not {status:?}; {}",
                run.got.status,
                codes(&run.printed())
            )
        });
    }
}

/// One Redis command as a line, its whole answer on standard output.
const REDIS: &str = r#"redis() { /usr/local/bin/node -e '
const socket = require("net").connect(6379, "127.0.0.1");
const words = process.argv.slice(1);
socket.write(`*${words.length}\r\n` + words.map((w) => `$${Buffer.byteLength(w)}\r\n${w}\r\n`).join(""));
socket.on("data", (d) => { process.stdout.write(d); socket.end(); });
' "$@"; }
sql() { curl -sS --fail-with-body "http://127.0.0.1:8123/" --data-binary "$1"; }
pid() { for p in /proc/[0-9]*; do case $(cat $p/comm) in $1*) echo ${p#/proc/};; esac; done; }
"#;

fn servers(out: &Out) {
    let total = Instant::now();
    let scratch = Scratch::new("twenty-servers");
    let config = operator(&servers_config(out));
    let loaded = out.must(load(&config, &LoadPolicy::default()), "the servers load");
    let shim = shim_copy(&scratch);
    let store = image_store(&scratch);
    super::pull_images(
        &store,
        loaded
            .containers
            .iter()
            .map(|c| (c.image.as_str(), c.digest.as_str())),
    );
    let linux = linux_sandbox(&scratch, &store, shim);
    let pods: Pods = out.must(
        ReplicaPods::new(parts(Arc::clone(&linux), &linux, &store)),
        "the parts",
    );
    let mut held = Held {
        pods: &pods,
        out: Some(out),
        open: Vec::new(),
        prepared: Vec::new(),
    };
    let workspace = super::super::workspace_of(vec![("README", b"servers\n".to_vec())]);
    let prepared = out.must_replica(
        out.timed("prepare (artifacts, Redis build, unpacking, seal)", || {
            pods.prepare(&config, &workspace, None).result
        }),
        "prepare",
    );
    held.prepared.push(prepared.clone());
    let pod = out.must_replica(
        pods.open(&prepared, Phase::Verify, &workspace, vec![]),
        "open",
    );
    held.open.push(pod.clone());
    let pod = Servers {
        out,
        pods: &pods,
        pod,
        failed: std::cell::RefCell::new(Vec::new()),
    };
    let zero = ExitStatus::Code(0);
    out.say(format!("the servers on {}", platform()));

    // What the pod holds with none of them, then both idle for 10 s, three
    // times, then Redis alone.
    pod.run("an empty command", true, "sleep 2");
    for k in 1..=3 {
        let what = format!("both servers idle, {k}");
        let script = format!(
            "exec sh {SERVICES} sh -c '\
             sleep 10; id -u; for p in /proc/[0-9]*; do case $(cat $p/comm) in \
             boneli-*) grep -E \"^(Name|RssAnon|Threads)\" $p/status | tr \"\\n\\t\" \"  \"; \
             echo;; esac; done; du -sk /tmp/boneli-services.*'"
        );
        let run = pod.run(&what, true, &script);
        out.say(run.printed());
        pod.wants(&what, &run, zero);
    }
    let what = "Redis alone, idle";
    let run = pod.run(what, false, &format!("exec sh {SERVICES} sleep 10"));
    pod.wants(what, &run, zero);

    // `runs_share_no_server_state`: run 1 leaves a key, a function, a row
    // and a detached process; run 2 sees none of them.
    let what = "run 1 writes to both servers";
    let run = pod.run(
        what,
        true,
        &format!(
            "cat >/tmp/one.sh <<'END'\nset -e\n{REDIS}\n\
             redis SET left behind\nredis FUNCTION LOAD \"#!lua name=left\n\
             redis.register_function('left', function() return 1 end)\"\n\
             sql 'CREATE DATABASE left'\n\
             sql 'CREATE TABLE left.t (a LowCardinality(String), j JSON, t DateTime) ENGINE = MergeTree ORDER BY a TTL t + INTERVAL 1 DAY'\n\
             sql 'ALTER TABLE left.t ADD COLUMN b UInt32 SETTINGS alter_sync = 2, mutations_sync = 2'\n\
             sql \"INSERT INTO left.t SELECT 'a', '{{\\\"k\\\":1}}', now(), number FROM numbers(1000000)\"\n\
             sql 'SELECT count(), uniqExact(b) FROM left.t'\nsql 'OPTIMIZE TABLE left.t FINAL'\n\
             redis DBSIZE\nsetsid sleep 600 >/dev/null 2>&1 &\nEND\nexec sh {SERVICES} sh /tmp/one.sh"
        ),
    );
    out.say(run.printed());
    pod.wants(what, &run, zero);
    pod.holds(
        run.printed().contains("1000000\t1000000") && run.printed().contains(":1"),
        || "run 1 wrote nothing".to_owned(),
    );
    let what = "run 2 sees none of it";
    let run = pod.run(
        what,
        true,
        &format!(
            "cat >/tmp/two.sh <<'END'\nset -e\n{REDIS}\necho \"keys $(redis DBSIZE)\"\n\
             echo \"functions $(redis FUNCTION LIST)\"\n\
             echo \"databases $(sql 'SELECT count() FROM system.databases WHERE name = $$left$$')\"\n\
             echo \"sleeps $(pid sleep | wc -l)\"\n\
             echo \"directories $(ls -d /tmp/boneli-services.* | wc -l)\"\nEND\n\
             exec sh {SERVICES} sh /tmp/two.sh"
        ),
    );
    let seen = run.printed().replace('\r', "");
    out.say(&seen);
    pod.wants(what, &run, zero);
    pod.holds(
        seen == "keys :0\nfunctions *0\ndatabases 0\nsleeps 0\ndirectories 1",
        || format!("run 2 saw {seen:?}"),
    );

    // `a_dead_server_is_red`: a taken port, a server that cannot start and
    // one that dies while the command runs, whatever that command exits
    // with; and the command's own code otherwise.
    let listener = |port: u16| {
        format!(
            "/usr/local/bin/node -e 'require(\"net\").createServer().listen({port}, \"127.0.0.1\")' & \
             sleep 2; "
        )
    };
    let started = "echo the command ran";
    let cases = [
        (
            "Redis' port is taken",
            "port 6379: open",
            format!("{}exec sh {SERVICES} {started}", listener(6379)),
        ),
        (
            "ClickHouse's port is taken",
            "port 8123: open",
            format!("{}exec sh {SERVICES} {started}", listener(8123)),
        ),
        (
            "ClickHouse cannot start",
            "the server on port 8123 ended",
            format!("exec prlimit --nproc=40:40 sh {SERVICES} {started}"),
        ),
    ];
    for (what, says, script) in cases {
        let run = pod.run(what, true, &script);
        pod.wants(what, &run, NO_SERVER);
        pod.holds(
            run.printed().is_empty() && run.errors().contains(says),
            || format!("{what}: the command ran or {says:?} is not said"),
        );
    }
    for server in ["boneli-redis", "boneli-click"] {
        let what = format!("{server} dies during the run");
        let run = pod.run(
            &what,
            true,
            &format!(
                "cat >/tmp/die.sh <<'END'\n{REDIS}\nkill -9 $(pid {server})\nsleep 1\nexit 0\nEND\n\
                 exec sh {SERVICES} sh /tmp/die.sh"
            ),
        );
        pod.wants(&what, &run, NO_SERVER);
    }
    let what = "the command's own exit";
    let run = pod.run(what, true, &format!("exec sh {SERVICES} sh -c 'exit 7'"));
    pod.wants(what, &run, ExitStatus::Code(7));
    let failed = pod.failed.take();
    drop(held);
    out.say(format!(
        "servers: total {:.1} s",
        total.elapsed().as_secs_f64()
    ));
    out.check(failed.is_empty(), || failed.join("\n"));
}

/// The variable that names the job's share of a mode.
const PART: &str = "BONELI_TWENTY_PART";

/// The folder `choose` reads.
const LOGS: &str = "BONELI_TWENTY_LOGS";

/// The files of the suite's baseline.
const LIST_FILE: &str = "fixtures/twenty-integration-part.txt";

/// The run pods' workspace: the server's `dist` joins the setup's builds.
/// After an open it holds 998,532 to 1,006,100 KiB, 95 to 96 % of the
/// shipped 1 GiB (ADR-125, D4). The 2 GiB are assumed.
const RUN_WORKSPACE: (&str, &str) = (
    "workspace_bytes = 1073741824",
    "workspace_bytes = 2147483648",
);

/// The guard gives the worker that holds the app 10 s to close it and end,
/// where jest force-exits it after 500 ms (ADR-077, D4): the grace the
/// guard already gives a restart for memory. Still there then, it counts as
/// force-exited and the run fails, as today. A prototype: the shipped guard
/// is not changed here.
const GUARD_WAIT: (&str, &str) = (
    r#"{{ return; }} seen[this.boneliRan ? "forced" : "fresh"] += 1; return old(); }});"#,
    r#"{{ return; }} if (process.env.BONELI_APP_WORKER === "1" && this.boneliEnd && !this.boneliLate) {{ this.boneliLate = setTimeout(() => this.forceExit(), 10000); return; }} seen[this.boneliRan ? "forced" : "fresh"] += 1; return old(); }});"#,
);
const GUARD_ENDED: (&str, &str) = (
    "clearTimeout(this.boneliTimer); if (this.boneliEnd)",
    "clearTimeout(this.boneliTimer); if (a[0] === 0) {{ clearTimeout(this.boneliLate); }} if (this.boneliEnd)",
);

/// The files a run is given, one path per line, and what the reporter of
/// the measurement writes about them.
const LIST: &str = "/tmp/boneli-files.txt";
const TIMES: &str = "/tmp/boneli-files.tsv";
const LISTED: (&str, &str) = (
    "BONELI_APP_WORKER = \"1\"",
    "BONELI_APP_WORKER = \"1\", BONELI_FILES = \"/tmp/boneli-files.txt\"",
);

const SUFFIX: &str = ".integration-spec.ts";
const SUITE: &str = "integration";
const PSQL: &str = "/usr/lib/postgresql/18/bin/psql";
const ENV_TEST: &str = "packages/twenty-server/.env.test";

/// The largest unreclaimable part a 14 GiB pod is allowed to hold (/1.4,
/// ADR-102 D5).
const UNRECLAIMABLE: u64 = 10_737_418_240;

/// `replicas/twenty.toml` with the suite, its servers and its data.
fn integration_config(out: &Out) -> String {
    let mut text = shipped(out);
    for change in [RUN_TMP, RUN_WORKSPACE, GUARD_WAIT, GUARD_ENDED] {
        text = once(out, &text, change);
    }
    format!("{text}\n{}", once(out, &addition(out), LISTED))
}

/// What the pods' cgroups held, four times a second for as long as it lives.
struct Series {
    stop: Arc<AtomicBool>,
    samples: Arc<Mutex<Vec<(Instant, u64, u64)>>>,
}

impl Series {
    fn start() -> Series {
        let stop = Arc::new(AtomicBool::new(false));
        let samples = Arc::new(Mutex::new(Vec::new()));
        let (end, kept) = (Arc::clone(&stop), Arc::clone(&samples));
        std::thread::spawn(move || {
            while !end.load(Ordering::Relaxed) {
                let (mut current, mut unreclaimable) = (0u64, 0u64);
                for c in pod_cgroups() {
                    let read = |name| fs::read_to_string(c.join(name)).unwrap_or_default();
                    current = current.max(read("memory.current").trim().parse().unwrap_or(0));
                    let held = read("memory.stat")
                        .lines()
                        .filter_map(|l| l.split_once(' '))
                        .filter(|(k, _)| matches!(*k, "anon" | "shmem" | "kernel"))
                        .filter_map(|(_, v)| v.trim().parse::<u64>().ok())
                        .sum();
                    unreclaimable = unreclaimable.max(held);
                }
                kept.lock().unwrap_or_else(PoisonError::into_inner).push((
                    Instant::now(),
                    current,
                    unreclaimable,
                ));
                std::thread::sleep(Duration::from_millis(250));
            }
        });
        Series { stop, samples }
    }

    /// The largest total and unreclaimable part from `from` to `to`.
    fn most(&self, from: Instant, to: Instant) -> (u64, u64) {
        self.samples
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(at, _, _)| (from..=to).contains(at))
            .fold((0, 0), |a, s| (a.0.max(s.1), a.1.max(s.2)))
    }
}

impl Drop for Series {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// The slowest placement of an artifact the measurement accepts, in B/s: a
/// quarter of the product's 1,048,576. On the hosted x86_64 runner one
/// append of 98,301 B took 0.115 s in Twenty's Prepare pod (run
/// 51399115425), 855,000 B/s, so ClickHouse's 185,607,757 B did not arrive
/// within the product's 207 s.
const PLACEMENT_RATE: u64 = 262_144;

/// One test file in one run, from the measurement's reporter.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Row {
    ms: u64,
    passed: u64,
    /// `None`: the file itself failed, before or beside its cases.
    failed: Option<u64>,
    skipped: u64,
    heap: u64,
    /// Why it failed: how often each word of the reporter's own list
    /// stands in the failures, by the word's number.
    why: String,
}

impl Row {
    fn green(&self) -> bool {
        self.failed == Some(0) && self.passed > 0
    }

    fn cases(&self) -> (u64, Option<u64>, u64) {
        (self.passed, self.failed, self.skipped)
    }
}

/// The reporter's lines by path; a line of another shape is an error.
fn rows(text: &str) -> Result<BTreeMap<String, Row>, String> {
    let mut rows = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        let wrong = || format!("line {} of the reporter is not one of its rows", n + 1);
        let [path, ms, passed, failed, skipped, heap, why] = line
            .split('\t')
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| wrong())?;
        let number = |t: &str| t.parse::<u64>().map_err(|_| wrong());
        // Numbers in a frame of ours, or the line is refused.
        let counts = |w: &str| {
            w.strip_prefix('w')
                .and_then(|w| w.split_once('='))
                .is_some_and(|(i, n)| i.parse::<u8>().is_ok() && n.parse::<u32>().is_ok())
        };
        if !why.is_empty() && !why.split(',').all(counts) {
            return Err(wrong());
        }
        let row = Row {
            ms: number(ms)?,
            passed: number(passed)?,
            failed: (failed != "error").then(|| number(failed)).transpose()?,
            skipped: number(skipped)?,
            heap: number(heap)?,
            why: why.to_owned(),
        };
        if rows.insert(path.to_owned(), row).is_some() {
            return Err(wrong());
        }
    }
    Ok(rows)
}

/// Whether a part may list `files`: sorted by bytes, each once, each of
/// the suite and none marked. The error counts and never names (edge case
/// `the_part_names_no_marked_file`).
fn part_problem(out: &Out, files: &[String]) -> Option<String> {
    let marked = files.iter().filter(|f| out.is_marked_file(f)).count();
    if marked > 0 {
        return Some(format!("the part lists {marked} marked file(s)"));
    }
    if files.is_empty() || !files.is_sorted_by(|a, b| a < b) {
        return Some("the part is empty, unsorted or names a file twice".to_owned());
    }
    let foreign = files.iter().filter(|f| !f.ends_with(SUFFIX)).count();
    (foreign > 0).then(|| format!("{foreign} file(s) of the part are not of the suite"))
}

/// The lines of our own helpers in a command's standard error, each as the
/// phrase it starts with and the numbers after it: no other word of it.
fn own_lines(stderr: &[u8]) -> Vec<String> {
    const OWN: &[&str] = &[
        "boneli services: up in ",
        "boneli services: the server on port ",
        "boneli app: up in ",
        "boneli app: closed in ",
        "boneli app: the app did not close",
    ];
    String::from_utf8_lossy(stderr)
        .lines()
        .filter_map(|line| {
            let own = OWN.iter().find(|own| line.starts_with(**own))?;
            let numbers: Vec<&str> = line[own.len()..]
                .split(|c: char| !c.is_ascii_digit())
                .filter(|n| !n.is_empty())
                .collect();
            Some(format!("{own}{}", numbers.join(", ")))
        })
        .collect()
}

/// Takes the app's start out of the first file's time: the worker starts
/// the app for the first file it runs, and the files run by their paths'
/// bytes, as `rows` is sorted. In band the app starts before every file,
/// and no such line is written.
fn without_start(rows: &mut BTreeMap<String, Row>, stderr: &[u8]) {
    let start = own_lines(stderr)
        .iter()
        .find_map(|l| l.strip_prefix("boneli app: up in ")?.parse::<u64>().ok());
    if let Some((start, mut first)) = start.zip(rows.first_entry()) {
        let row = first.get_mut();
        row.ms = row.ms.saturating_sub(start);
    }
}

/// `text` with every word that is neither a number nor one of `words` as
/// `?`.
fn figures(text: &str, words: &[&str]) -> String {
    let shown = |word: &str| {
        let number = !word.is_empty()
            && word
                .chars()
                .all(|c| c.is_ascii_digit() || c == '%' || c == '-');
        if number || words.contains(&word) {
            word.to_owned()
        } else {
            "?".to_owned()
        }
    };
    text.lines()
        .map(|line| {
            let words: Vec<String> = line.split_whitespace().map(shown).collect();
            words.join(" ")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The overlay's cases by name, in the order the script prints them, each
/// with whether it holds; `None` for output of any other shape.
fn overlay_results(printed: &str) -> Option<Vec<(&'static str, bool)>> {
    const CASES: [&str; 7] = [
        "no final newline",
        "CRLF",
        "the key twice",
        "a dollar and a quote",
        "a hash",
        "no ClickHouse",
        "the file after the runs",
    ];
    let lines: Vec<&str> = printed.lines().collect();
    if lines.len() != CASES.len() {
        return None;
    }
    CASES
        .into_iter()
        .zip(lines)
        .map(|(case, line)| match line.strip_prefix(case)? {
            ": ok" => Some((case, true)),
            ": NOT OK" => Some((case, false)),
            _ => None,
        })
        .collect()
}

/// What a run of the suite's command gave, in figures; and counts of what
/// its outputs hold when a file is not green.
fn summary(out: &Out, what: &str, got: &ExecResult, rows: &BTreeMap<String, Row>) {
    let green = rows.values().filter(|r| r.green()).count();
    let ms: u64 = rows.values().map(|r| r.ms).sum();
    out.say(format!(
        "{what}: {:?}, {} files reported, {green} green, cases passed {}, failed {}, files \
         in error {}, skipped {}, {:.1} s in the files, heap {} MB at most",
        got.status,
        rows.len(),
        rows.values().map(|r| r.passed).sum::<u64>(),
        rows.values().filter_map(|r| r.failed).sum::<u64>(),
        rows.values().filter(|r| r.failed.is_none()).count(),
        rows.values().map(|r| r.skipped).sum::<u64>(),
        ms as f64 / 1_000.0,
        rows.values().map(|r| r.heap).max().unwrap_or(0),
    ));
    if green < rows.len() || rows.is_empty() {
        for (name, bytes) in [("output", &got.stdout), ("errors", &got.stderr)] {
            out.say(format!(
                "  codes in the withheld {name}: {}",
                codes(&String::from_utf8_lossy(bytes))
            ));
        }
    }
}

/// What the port made of a selection: counts, or the error's kind.
fn port_line(out: &Out, what: &str, seconds: f64, got: &Result<TestReport, ReplicaError>) {
    match got {
        Ok(report) => {
            let cases: Vec<CaseOutcome> = report
                .runs
                .iter()
                .flat_map(|r| &r.cases)
                .map(|c| c.outcome)
                .collect();
            let of = |o: CaseOutcome| cases.iter().filter(|c| **c == o).count();
            out.say(format!(
                "{what} through the port: green {}, {seconds:.1} s, cases passed {}, failed \
                 {}, errored {}, skipped {}",
                report.green,
                of(CaseOutcome::Passed),
                of(CaseOutcome::Failed),
                of(CaseOutcome::Errored),
                of(CaseOutcome::Skipped)
            ));
        }
        Err(e) => out.say(format!(
            "{what} through the port: {} after {seconds:.1} s",
            out.error(e)
        )),
    }
}

/// One line per file of the part that is not green, or per file of it with
/// `all`. A path the reporter wrote is printed only if we listed it.
fn file_lines(out: &Out, files: &[String], times: &BTreeMap<String, Row>, all: bool) {
    for (f, row) in times.iter().filter(|(f, _)| files.contains(f)) {
        if !row.green() || all {
            out.say(format!("file {f}: {}/{:?}", row.ms, row.cases()));
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Way {
    /// In jest's worker, as the suite declares it.
    Worker,
    /// In jest's own process, as upstream runs it, for the comparison.
    InBand,
}

/// Twenty prepared with the integration suite.
struct Suited {
    out: Arc<Out>,
    shipped: Shipped,
    series: Series,
    total: Instant,
}

/// One open pod of [`Suited`].
struct Pod<'a> {
    of: &'a Suited,
    id: ReplicaPodId,
}

impl Suited {
    fn prepare() -> Suited {
        let out = Arc::new(Out::measuring());
        let total = Instant::now();
        let shipped = shipped_text(
            &integration_config(&out),
            None,
            out.must(
                ArtifactTimeouts::new(
                    Duration::from_secs(30),
                    Duration::from_secs(30),
                    PLACEMENT_RATE,
                ),
                "the artifacts' limits",
            ),
            Arc::clone(&out),
        );
        Suited {
            out,
            shipped,
            // After the prepare: a sample makes the kernel sum the pod's
            // counters, and the placement of an artifact is one command
            // per 98,301 B under one deadline.
            series: Series::start(),
            total,
        }
    }

    fn held(&self) -> Held<'_, driver::Pods> {
        Held {
            pods: &*self.shipped.pods,
            out: Some(&self.out),
            open: Vec::new(),
            prepared: vec![self.shipped.prepared.clone()],
        }
    }

    fn suite(&self) -> &Suite {
        let suites = &self.shipped.loaded.tests.suites;
        self.out
            .some(suites.iter().find(|s| s.name == SUITE), "the suite")
    }

    /// What each command since `mark` that took a second or more held.
    fn windows(&self, mark: usize) {
        for s in self.shipped.recorder.seen().iter().skip(mark) {
            if s.millis >= 1_000 {
                self.window(s);
            }
        }
    }

    fn window(&self, s: &Seen) -> u64 {
        let from = s.ended - Duration::from_millis(s.millis);
        let (current, unreclaimable) = self.series.most(from, s.ended);
        self.out.say(format!(
            "memory of {}{}: {:.1} s, {current} B at most, {unreclaimable} B of it unreclaimable \
             ({} of {UNRECLAIMABLE} B)",
            if s.data_step { "data step " } else { "" },
            s.what,
            s.millis as f64 / 1_000.0,
            if unreclaimable <= UNRECLAIMABLE {
                "within"
            } else {
                "OVER"
            },
        ));
        unreclaimable
    }

    /// A `Verify` pod on the checkout, held by `held` until it is closed.
    fn open<'a>(&'a self, held: &mut Held<'_, driver::Pods>, which: &str) -> Pod<'a> {
        let mark = self.shipped.recorder.seen().len();
        let opened = self.out.timed(&format!("open ({which})"), || {
            self.shipped.pods.open(
                &self.shipped.prepared,
                Phase::Verify,
                &self.shipped.workspace,
                vec![],
            )
        });
        self.windows(mark);
        let id = self.out.must_replica(opened, "open");
        held.open.push(id.clone());
        let pod = Pod { of: self, id };
        let started = Instant::now();
        for _ in 0..20 {
            pod.sh("exit 0", &[]);
        }
        self.out.say(format!(
            "an empty command in the pod: {:.3} s, the mean of 20",
            started.elapsed().as_secs_f64() / 20.0
        ));
        self.out.say(format!(
            "in the pod after the open:\n{}",
            figures(
                &pod.sh("du -skx packages/twenty-server/dist /tmp 2>/dev/null; df -k /workspace /tmp | tail -n 2; grep -E '^(anon|shmem|kernel) ' /sys/fs/cgroup/memory.stat 2>/dev/null; exit 0", &[]),
                &[
                    "packages/twenty-server/dist",
                    "/workspace",
                    "/tmp",
                    "tmpfs",
                    "overlay",
                    "anon",
                    "shmem",
                    "kernel",
                ],
            )
        ));
        pod
    }

    fn close(&self, held: &mut Held<'_, driver::Pods>, pod: Pod<'_>) {
        held.open.retain(|p| p != &pod.id);
        self.out
            .must_replica(self.shipped.pods.close(&pod.id), "close");
    }

    /// Three baselines of `files` in one pod: in the worker with a cold and
    /// a warm cache, then in band; and one line per unmarked file.
    fn three_ways(&self, pod: &Pod<'_>, files: &[String]) -> [BTreeMap<String, Row>; 3] {
        pod.list(files);
        let cold = pod.pass("worker, cold cache", "cold", Way::Worker, true);
        let warm = pod.pass("worker, warm cache", "warm", Way::Worker, false);
        let band = pod.pass("in band, cold cache", "band", Way::InBand, true);
        let ways = [cold, warm, band];
        self.out
            .say("file: cold, warm and in band as ms/passed/failed/skipped");
        let mut marked = [0usize; 2];
        let (mut same, mut differ, mut green) = (0usize, 0usize, 0usize);
        for f in files {
            let got: Vec<Option<&Row>> = ways.iter().map(|w| w.get(f)).collect();
            let is_green = got.iter().take(2).all(|r| r.is_some_and(Row::green));
            if self.out.is_marked_file(f) {
                marked[usize::from(is_green)] += 1;
                continue;
            }
            let cases: BTreeSet<_> = got.iter().map(|r| r.map(Row::cases)).collect();
            if cases.len() == 1 {
                same += 1;
            } else {
                differ += 1;
            }
            green += usize::from(is_green);
            let shown: Vec<String> = got
                .iter()
                .map(|r| match r {
                    None => "-".to_owned(),
                    Some(r) => format!(
                        "{}/{}/{}/{}",
                        r.ms,
                        r.passed,
                        r.failed.map_or("error".to_owned(), |f| f.to_string()),
                        r.skipped
                    ),
                })
                .collect();
            let why: BTreeSet<&str> = got
                .iter()
                .filter_map(|r| r.map(|r| r.why.as_str()))
                .filter(|w| !w.is_empty())
                .collect();
            let why: Vec<&str> = why.into_iter().collect();
            self.out
                .say(format!("file {f}: {} {}", shown.join(" "), why.join(" | ")).trim_end());
        }
        self.out.say(format!(
            "{} files: unmarked green in both worker runs {green}, the same cases in all three \
             {same}, others {differ}; marked green {}, marked not green {}",
            files.len(),
            marked[1],
            marked[0]
        ));
        ways
    }

    /// Five unmarked files, evenly over the suite.
    fn sample(&self, pod: &Pod<'_>) -> Vec<String> {
        let unmarked: Vec<String> = pod
            .files()
            .into_iter()
            .filter(|f| !self.out.is_marked_file(f))
            .collect();
        (0..5)
            .filter_map(|k| unmarked.get(unmarked.len() * (2 * k + 1) / 10).cloned())
            .collect()
    }

    fn small(&self) {
        let mut held = self.held();
        let pod = self.open(&mut held, "small, first pod");
        let files = self.sample(&pod);
        pod.sh("cp \"$1\" /tmp/env.before", &[ENV_TEST]);
        self.three_ways(&pod, &files);
        pod.overlay();
        self.close(&mut held, pod);

        // As a gate runs it: the port's own verdict on the suite, on one of
        // its files and on one of its cases.
        let pod = self.open(&mut held, "small, second pod");
        pod.list(&files);
        let report = pod.port(
            "the suite",
            "suite",
            &Selection::Suite {
                suite: SUITE.to_owned(),
            },
        );
        if let Some((report, file)) = report.as_ref().zip(files.first()) {
            let path = self.out.must(
                RelativePath::parse(file).map_err(|_| "not a canonical path"),
                "a test file's path",
            );
            pod.port("one file", "file", &Selection::File { file: path.clone() });
            let case = report
                .runs
                .iter()
                .flat_map(|r| &r.cases)
                .find(|c| c.file == *file && c.outcome == CaseOutcome::Passed);
            if let Some(case) = case {
                pod.port(
                    "one case",
                    "case",
                    &Selection::Single {
                        file: path,
                        name: case.name.clone(),
                    },
                );
            }
        }
        self.close(&mut held, pod);
        self.done("small");
    }

    fn shard(&self) {
        let part = given(&self.out, std::env::var(PART), PART, "a share as i/n");
        let numbers = part
            .split_once('/')
            .and_then(|(i, n)| Some((i.parse::<usize>().ok()?, n.parse::<usize>().ok()?)))
            .filter(|(i, n)| i < n);
        let (i, n) = self.out.some(numbers, "a share as i/n");
        let mut held = self.held();
        let pod = self.open(&mut held, &format!("shard {part}"));
        let files: Vec<String> = pod.files().into_iter().skip(i).step_by(n).collect();
        self.three_ways(&pod, &files);
        self.close(&mut held, pod);
        self.done("shard");
    }

    fn lint(&self) {
        let mut held = self.held();
        for k in 1..=3 {
            let mark = self.shipped.recorder.seen().len();
            let opened = super::code_checks::open_checked(
                &self.out,
                &self.shipped.pods,
                &self.shipped.recorder,
                &mut held,
                &self.shipped.prepared,
                &self.shipped.workspace,
                &format!("lint {k}"),
                &[],
            );
            self.windows(mark);
            let (id, runs) = self.out.must_replica(opened, "open_checked");
            for r in runs {
                self.out.say(format!(
                    "check {} {k}: {:?}, {:?}",
                    r.check, r.outcome, r.status
                ));
            }
            self.close(&mut held, Pod { of: self, id });
        }
        self.done("lint");
    }

    fn part(&self) {
        let files: Vec<String> = read(&self.out, LIST_FILE)
            .lines()
            .map(str::to_owned)
            .collect();
        if let Some(problem) = part_problem(&self.out, &files) {
            self.out.fail(problem);
        }
        let mut held = self.held();
        let mut red = 0;
        for p in 1..=2 {
            let pod = self.open(&mut held, &format!("part, pod {p}"));
            pod.list(&files);
            for r in 1..=3 {
                pod.sh("rm -rf /tmp/jest-cache-integration", &[]);
                let selection = Selection::Suite {
                    suite: SUITE.to_owned(),
                };
                let what = format!("baseline {r} of pod {p}");
                let report = pod.port(&what, &format!("part-{r}"), &selection);
                let covered: BTreeSet<&str> = report
                    .iter()
                    .flat_map(|t| &t.runs)
                    .flat_map(|r| &r.cases)
                    .filter(|c| c.outcome == CaseOutcome::Passed)
                    .map(|c| c.file.as_str())
                    .collect();
                let whole = files
                    .iter()
                    .filter(|f| covered.contains(f.as_str()))
                    .count();
                let green = report.as_ref().is_some_and(|r| r.green) && whole == files.len();
                self.out.say(format!(
                    "{what}: {}, {whole} of {} files with a passed case",
                    if green { "GREEN" } else { "RED" },
                    files.len()
                ));
                red += usize::from(!green);
                file_lines(&self.out, &files, &pod.times(), (p, r) == (1, 1));
            }
            self.close(&mut held, pod);
        }
        self.done("part");
        self.out.say(format!("red baselines: {red} of 6"));
        self.out
            .check(red == 0, || format!("{red} of 6 baselines are red"));
    }

    fn done(&self, mode: &str) {
        self.out.say(format!(
            "{mode}: total {:.1} s",
            self.total.elapsed().as_secs_f64()
        ));
    }
}

impl Pod<'_> {
    /// A script of ours in the app's container: its standard output, which
    /// must hold nothing of Twenty but paths.
    fn sh(&self, script: &str, args: &[&str]) -> String {
        let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
        let environment = [("PATH".to_owned(), "/usr/local/bin:/usr/bin:/bin".to_owned())];
        let got = sh_in_pod(
            &self.of.out,
            &self.of.shipped.pods,
            &self.id,
            &environment,
            script,
            &args,
        );
        self.of.out.check(got.status == ExitStatus::Code(0), || {
            format!("a script of the measurement: {:?}", got.status)
        });
        String::from_utf8_lossy(&got.stdout).into_owned()
    }

    /// Every file of the suite in the checkout, by its path's bytes.
    fn files(&self) -> Vec<String> {
        let mut files: Vec<String> = self
            .sh(
                "find packages/twenty-server -name node_modules -prune -o -name dist -prune -o \
                 -type f -name \"*$1\" -print",
                &[SUFFIX],
            )
            .lines()
            .map(str::to_owned)
            .collect();
        files.sort();
        self.of
            .out
            .say(format!("{} files of the suite", files.len()));
        files
    }

    fn list(&self, files: &[String]) {
        self.sh(&format!("rm -f {LIST}"), &[]);
        for some in files.chunks(200) {
            let mut args = vec![LIST];
            args.extend(some.iter().map(String::as_str));
            self.sh("to=$1; shift; printf '%s\\n' \"$@\" >>\"$to\"", &args);
        }
    }

    /// What the reporter wrote, marked files included: the caller names none.
    fn times(&self) -> BTreeMap<String, Row> {
        let text = self.sh(&format!("cat {TIMES} 2>/dev/null; exit 0"), &[]);
        match rows(&text) {
            Ok(rows) => rows,
            // Our own words and a line's number.
            Err(own) => self.of.out.fail(own),
        }
    }

    /// The run's database, and how long its copy took and how large it is.
    fn database(&self, run: &RunId) -> String {
        let out = &self.of.out;
        let pods = &self.of.shipped.pods;
        let started = Instant::now();
        let data = out.must_replica(pods.run_data(&self.id, run), "the run's data");
        let url = out.some(data.database_url, "the run's database");
        let copied = started.elapsed().as_secs_f64();
        let size = exec_in(
            out,
            pods,
            &self.id,
            "db",
            PSQL,
            &[
                "-XAt",
                "-d",
                &url,
                "-c",
                "SELECT pg_database_size(current_database())",
            ],
        );
        let size = out.must(size.parse::<u64>(), "the database's size");
        out.say(format!(
            "the run's database: copied in {copied:.2} s, {size} B"
        ));
        url
    }

    /// The suite's command on the listed files, outside the port's verdict:
    /// a red run is a result here.
    fn pass(&self, what: &str, run: &str, way: Way, cold: bool) -> BTreeMap<String, Row> {
        let out = &self.of.out;
        let shipped = &self.of.shipped;
        if cold {
            self.sh("rm -rf /tmp/jest-cache-integration", &[]);
        }
        self.sh(&format!("rm -f {TIMES}"), &[]);
        let suite = self.of.suite();
        let values = Values {
            junit: Some(shipped.loaded.tests.junit.clone()),
            database_url: Some(self.database(&RunId::new(run.to_owned()))),
            ..Values::default()
        };
        let argv = suite.baseline_on(shipped.arch);
        let mut args: Vec<String> = argv
            .args
            .iter()
            .map(|a| out.must(a.render(&values), "an argument"))
            .collect();
        let mut environment: Vec<(String, String)> = suite
            .environment
            .0
            .iter()
            .map(|(k, v)| (k.clone(), out.must(v.render(&values), "a variable")))
            .collect();
        if way == Way::InBand {
            args.retain(|a| {
                !a.starts_with("--workerIdleMemoryLimit") && !a.ends_with("/boneli-jest-guard.js")
            });
            for a in &mut args {
                if a == "--maxWorkers=1" {
                    *a = "--runInBand".to_owned();
                }
            }
            environment.retain(|(k, _)| k != "BONELI_APP_WORKER");
            environment.push(("BONELI_IN_BAND".to_owned(), "1".to_owned()));
        }
        let id = out.must_replica(shipped.pods.sandbox(&self.id), "the pod's sandbox");
        let mark = shipped.recorder.seen().len();
        let got = out.must(
            shipped.pods.sandbox_port().exec(
                &id,
                &Command {
                    container: crate::name("app"),
                    program: argv.program.clone(),
                    args,
                    environment,
                },
                &suite.limits,
            ),
            what,
        );
        if let Some(seen) = shipped.recorder.seen().get(mark) {
            self.of.window(seen);
        }
        self.ours(&got);
        let mut rows = self.times();
        without_start(&mut rows, &got.stderr);
        summary(out, what, &got, &rows);
        rows
    }

    /// The lines of our own helpers in a run's output, and its refusals.
    fn ours(&self, got: &ExecResult) {
        for line in own_lines(&got.stderr) {
            self.of.out.say(format!("  {line}"));
        }
        let refusals: Vec<String> = got
            .refusals
            .entries
            .iter()
            .map(|r| format!("{} x {} {}", r.count, r.syscall, r.errno))
            .collect();
        self.of.out.say(format!(
            "  refused: {}; throttled {}",
            refusals.join(", "),
            got.throttled
        ));
    }

    /// A selection through the port, as a gate runs it: its report, or
    /// `None` with the error's kind printed.
    fn port(&self, what: &str, run: &str, selection: &Selection) -> Option<TestReport> {
        let out = &self.of.out;
        let run = RunId::new(run.to_owned());
        let url = self.database(&run);
        out.check(!url.is_empty(), || "no database".to_owned());
        self.sh(&format!("rm -f {TIMES}"), &[]);
        let mark = self.of.shipped.recorder.seen().len();
        let started = Instant::now();
        let got = self.of.shipped.pods.test(&self.id, &run, selection);
        let seconds = started.elapsed().as_secs_f64();
        if let Some(seen) = self
            .of
            .shipped
            .recorder
            .seen()
            .iter()
            .skip(mark)
            .max_by_key(|s| s.millis)
        {
            self.of.window(seen);
        }
        port_line(out, what, seconds, &got);
        got.ok()
    }

    /// The preload's edge cases, on texts of ours in place of the server's
    /// `.env.test`, read by the server's own `dotenv` and, for the
    /// variables in it, `dotenv-expand` (`the_overlay_wins`,
    /// `the_overlay_keeps_the_url`); and that the file itself is still the
    /// checkout's after the runs (`the_overlay_writes_nothing`).
    fn overlay(&self) {
        let out = &self.of.out;
        let got = overlay_results(&self.sh(OVERLAY, &[ENV_TEST]));
        let got = out.some(got, "the overlay's seven results");
        for (case, holds) in &got {
            out.say(format!(
                "overlay {case}: {}",
                if *holds { "ok" } else { "NOT OK" }
            ));
        }
        out.check(got.iter().all(|(_, holds)| *holds), || {
            "the overlay does not hold".to_owned()
        });
    }
}

/// Six texts under the preload, then the file against the commit's.
const OVERLAY: &str = r#"
file=$1; cd /workspace
cp "$file" /tmp/env.kept
check() {
  printf "$2" >"$file"
  got=$(cd packages/twenty-server && PG_DATABASE_URL="$3" REDIS_URL=redis://a CLICKHOUSE_URL="$4" \
    NODE_OPTIONS='--require /workspace/boneli-tools/node_modules/boneli-env-file.js' \
    node -e 'const v = require("dotenv").parse(require("fs").readFileSync(".env.test"));
      let e = v; try { e = require("dotenv-expand").expand({ parsed: { ...v }, processEnv: {} }).parsed; } catch {}
      const at = (u) => decodeURIComponent(u).split("5432/")[1];
      console.log([at(v.PG_DATABASE_URL), at(e.PG_DATABASE_URL), v.CLICKHOUSE_URL ?? "none", v.OTHER ?? ""].join(" "));')
  [ "$got" = "$5" ] && echo "$1: ok" || echo "$1: NOT OK"
}
own=postgresql://p@127.0.0.1:5432
check 'no final newline' 'OTHER=1\nPG_DATABASE_URL=postgresql://x/old' $own/new http://c 'new new http://c 1'
check 'CRLF' 'PG_DATABASE_URL=postgresql://x/old\r\nOTHER=1\r\n' $own/new http://c 'new new http://c 1'
check 'the key twice' 'PG_DATABASE_URL=postgresql://x/a\nPG_DATABASE_URL=postgresql://x/b\nOTHER=1\n' $own/new http://c 'new new http://c 1'
check 'a dollar and a quote' 'OTHER=1\n' "$own/a\$b'c" http://c "a\$b'c a\$b'c http://c 1"
check 'a hash' 'OTHER=1\n' "$own/a#b" http://c 'a#b a#b http://c 1'
check 'no ClickHouse' 'CLICKHOUSE_URL=http://old\nOTHER=1\n' $own/new '' 'new new none 1'
cp /tmp/env.kept "$file"
cmp -s "$file" /tmp/env.before && echo 'the file after the runs: ok' || echo 'the file after the runs: NOT OK'
"#;

/// Writes the part the two legs' logs give.
fn chosen(out: &Out) {
    let logs = given(out, std::env::var(LOGS), LOGS, "the folder of the logs");
    let leg = |arch: &str| {
        let text = out.must(fs::read_to_string(Path::new(&logs).join(arch)), arch);
        out.must(twenty_part::leg(&text), arch)
    };
    let (x86_64, arm64) = (leg("x86_64"), leg("arm64"));
    let part = twenty_part::choose(&x86_64, &arm64, twenty_part::BUDGET_MS);
    out.say(format!(
        "{} and {} files measured, {} eligible; the part: {} files of {} of {} areas, {:.1} s",
        x86_64.len(),
        arm64.len(),
        part.eligible,
        part.files.len(),
        part.areas,
        part.all_areas,
        part.ms as f64 / 1_000.0
    ));
    let to = Path::new(env!("CARGO_MANIFEST_DIR")).join(LIST_FILE);
    out.must(fs::write(to, part.files.join("\n") + "\n"), LIST_FILE);
}

/// The variable `name`, or a failure in a text of ours that names it and
/// what it takes: `Out::must` would print the error's length and no name.
fn given(out: &Out, got: Result<String, VarError>, name: &str, takes: &str) -> String {
    match got {
        Ok(value) => value,
        Err(_) => out.fail(format!("{name} is not set; it takes {takes}")),
    }
}

/// What `BONELI_TWENTY_MEASURE` names.
pub(super) fn measure() {
    let out = Out::measuring();
    let mode = given(&out, std::env::var(MODE), MODE, MODES);
    match mode.as_str() {
        "servers" => servers(&out),
        "small" => Suited::prepare().small(),
        "shard" => Suited::prepare().shard(),
        "lint" => Suited::prepare().lint(),
        "part" => Suited::prepare().part(),
        "choose" => chosen(&out),
        other => out.fail(format!("{MODE} is {other:?}; it takes {MODES}")),
    }
}

/// The servers' configuration loads, on every `cargo test`.
#[test]
fn servers_config_loads() {
    let out = Out::plain();
    let config = out.must(
        load(&operator(&servers_config(&out)), &LoadPolicy::default()),
        "the servers' configuration loads",
    );
    out.check(config.prepare.artifacts.len() == 2, || {
        "two artifacts".to_owned()
    });
}

/// `got` is `want`.
fn equal<A: std::fmt::Debug + PartialEq<B>, B: std::fmt::Debug>(out: &Out, got: &A, want: &B) {
    out.check(got == want, || format!("{got:?}, not {want:?}"));
}

/// The suite's configuration loads, on every `cargo test`: two artifacts,
/// one declared server, both suites, and the guard with its longer wait
/// still within one string's bound.
#[test]
fn integration_config_loads() {
    let out = Out::plain();
    let config = out.must(
        load(&operator(&integration_config(&out)), &LoadPolicy::default()),
        "the suite's configuration loads",
    );
    let suites: Vec<&str> = config
        .tests
        .suites
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    equal(&out, &suites, &["unit", SUITE]);
    equal(&out, &config.services.len(), &1);
    equal(&out, &config.prepare.artifacts.len(), &2);
    // The suite runs in the server's folder, and jest-junit names a file by
    // its path from there, so the prefix makes it the workspace's path,
    // which a selection's file is compared with.
    let prefix = |suite: &Suite| {
        let mut of = suite.environment.0.iter();
        let (_, value) = of.find(|(k, _)| k == "JEST_JUNIT_FILE_PATH_PREFIX")?;
        value.render(&Values::default()).ok()
    };
    let prefixes: Vec<Option<String>> = config.tests.suites.iter().map(prefix).collect();
    equal(
        &out,
        &prefixes,
        &[
            Some("./".to_owned()),
            Some("packages/twenty-server".to_owned()),
        ],
    );
}

#[test]
fn rows_are_read_or_refused() {
    let out = Out::plain();
    let read = |text: &str| out.must(rows(text), "the rows");
    let got = read("a\t12\t3\t0\t1\t90\t\nb\t5\t0\terror\t0\t91\tw0=2,w12=1\n");
    out.check(got["a"].green() && !got["b"].green(), || {
        "the rows' verdicts".to_owned()
    });
    equal(&out, &got["a"].cases(), &(3, Some(0), 1));
    // Skipped cases only are no pass.
    out.check(!read("a\t1\t0\t0\t4\t1\t")["a"].green(), || {
        "the rows' verdicts".to_owned()
    });
    for wrong in [
        "a\t1\t1\t0\t0\t1",
        "a\t1\t1\t-1\t0\t1\t",
        "a\t1\t1\t0\t0\t1\t\na\t1\t1\t0\t0\t1\t",
        // A word of the output in place of a count.
        "a\t1\t0\t1\t0\t1\tsecret",
        "a\t1\t0\t1\t0\t1\tw0=secret",
    ] {
        out.check(rows(wrong).is_err(), || format!("{wrong:?}"));
    }
}

#[test]
fn the_first_file_does_not_pay_for_the_start() {
    let out = Out::plain();
    let read = || out.must(rows("a\t120\t1\t0\t0\t9\t\nb\t50\t1\t0\t0\t9\t\n"), "rows");
    for (stderr, want) in [
        ("boneli app: up in 100 ms\nboneli app: closed in 7 ms\n", 20),
        ("boneli app: up in 130 ms\n", 0),
        ("nothing of ours\n", 120),
    ] {
        let mut got = read();
        without_start(&mut got, stderr.as_bytes());
        equal(&out, &(got["a"].ms, got["b"].ms), &(want, 50));
    }
}

/// Edge case: a marked file in the part stops the job with a count, and no
/// text names it.
#[test]
fn the_part_names_no_marked_file() {
    let out = Out::redacted();
    let marked = "packages/x/marked.integration-spec.ts";
    out.marked(|m| m.add_file(marked));
    let list = |files: &[&str]| files.iter().map(|f| (*f).to_owned()).collect::<Vec<_>>();
    let plain = "packages/x/a.integration-spec.ts";
    equal(&out, &part_problem(&out, &list(&[plain])), &None);
    let problem = out.some(part_problem(&out, &list(&[plain, marked])), "a refusal");
    equal(&out, &problem, &"the part lists 1 marked file(s)");
    for wrong in [
        &[][..],
        &[plain, plain],
        &["b.integration-spec.ts", plain, "a"],
        &["a.spec.ts"],
    ] {
        out.check(part_problem(&out, &list(wrong)).is_some(), || {
            format!("{wrong:?}")
        });
    }
}

/// Each function that turns an output into a line keeps no word of it.
#[test]
fn lines_are_built_of_known_words() {
    let out = Out::plain();
    let title = "SumService adds the seat price";
    equal(
        &out,
        &own_lines(
            format!(
                "boneli services: up in 124 ms, 20 {title}\n{title}\n  boneli app: up in 3 ms\n\
                 boneli app: the app did not close\n"
            )
            .as_bytes(),
        ),
        &[
            "boneli services: up in 124, 20",
            "boneli app: the app did not close",
        ],
    );
    equal(
        &out,
        &figures(
            &format!("12\t/tmp\n{title}\ntmpfs 5% -\n"),
            &["/tmp", "tmpfs"],
        ),
        &"12 /tmp\n? ? ? ? ?\ntmpfs 5% -",
    );
    let good = "no final newline: ok\nCRLF: ok\nthe key twice: ok\na dollar and a quote: ok\n\
                a hash: NOT OK\nno ClickHouse: ok\nthe file after the runs: ok\n";
    let got = out.some(overlay_results(good), "seven results");
    equal(&out, &got.iter().filter(|(_, ok)| *ok).count(), &6);
    for wrong in [
        "",
        &good.replace("CRLF: ok", title),
        &good.replace("CRLF: ok", &format!("CRLF: ok {title}")),
        &format!("{good}{title}\n"),
    ] {
        equal(&out, &overlay_results(wrong), &None);
    }
}

/// What `f` prints and fails with in a measurement holds each of `kept` and
/// no word of a test's title or of a file we did not list.
fn withholds(kept: &[&str], f: impl FnOnce(&Out)) {
    let out = Out::measuring();
    let ((), lines) = out.capture(|| f(&out));
    let shown = lines.join("\n");
    let plain = Out::plain();
    for word in kept {
        plain.check(shown.contains(word), || format!("no {word:?} in {shown:?}"));
    }
    for word in ["Sum", "seat", "price", "sum.spec", "util"] {
        plain.check(!shown.contains(word), || format!("{word:?} in {shown:?}"));
    }
}

/// An output that names a case and a file, as jest writes a failure.
const FAILURE: &str = "SumService adds the seat price (src/util/sum.spec.ts): ECONNREFUSED\n";

fn failed_exec() -> ExecResult {
    ExecResult {
        status: ExitStatus::Code(1),
        stdout: FAILURE.into(),
        stderr: FAILURE.into(),
        refusals: Refusals::none(),
        throttled: false,
    }
}

const COUNTED: &str = "\"ECONNREFUSED\" x 1";

/// Every line the measurement makes of a command's output, of an error and
/// of the reporter's paths is counts, with the text itself given to it.
#[test]
fn no_line_holds_an_output_an_error_or_a_foreign_path() {
    let failed = failed_exec();
    withholds(&["servers: Code(1)", "stderr: ", COUNTED], |out| {
        let run = Run {
            got: failed_exec(),
            memory: Memory {
                samples: 1,
                current: 2,
                unreclaimable: 1,
                events: [0; 3],
            },
            seconds: 1.0,
        };
        run.say(out, "servers");
    });
    withholds(
        &["withheld output: ", "withheld errors: ", COUNTED],
        |out| {
            summary(out, "pass", &failed, &BTreeMap::new());
        },
    );
    withholds(
        &["one case through the port: Selection (", COUNTED],
        |out| {
            let error = ReplicaError::Selection {
                detail: FAILURE.to_owned(),
                failures: Vec::new(),
            };
            port_line(out, "one case", 1.0, &Err(error));
        },
    );
    withholds(&["--- stdout tail of baseline", COUNTED], |out| {
        out.say(driver::output_tails(out, "baseline", &failed));
    });
    withholds(&["--- egress.log", COUNTED], |out| {
        out.say(driver::egress_file(out, "egress.log", FAILURE));
    });
    withholds(&["error: ", COUNTED], |out| {
        let error = SandboxError::Failed {
            detail: FAILURE.to_owned(),
            origin: FaultOrigin::Workload,
        };
        out.say(driver::error_status(out, &error));
    });
    let listed = "packages/x/a.integration-spec.ts";
    withholds(&["file packages/x/a.integration-spec.ts: 5/"], |out| {
        let row = "5\t1\t0\t0\t9\t";
        let text = format!("{listed}\t{row}\npackages/x/util/sum.spec.ts\t{row}\n");
        let times = out.must(rows(&text), "the rows");
        file_lines(out, &[listed.to_owned()], &times, true);
    });
}

/// A variable that is not set is named, with what it takes.
#[test]
fn a_missing_variable_is_named() {
    let failed = std::panic::catch_unwind(|| {
        given(&Out::measuring(), Err(VarError::NotPresent), MODE, MODES)
    });
    let out = Out::plain();
    let text = failed.err().and_then(|e| e.downcast::<String>().ok());
    let text = out.some(text, "a text of ours");
    equal(
        &out,
        &text.as_str(),
        &"replica acceptance: BONELI_TWENTY_MEASURE is not set; it takes servers, small, \
          shard, lint, part or choose",
    );
}

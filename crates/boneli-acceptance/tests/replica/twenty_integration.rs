//! What Twenty's integration suite needs in a real `Verify` pod (#292,
//! ADR-124): the measurement behind the decision that a suite may declare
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

use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use boneli_app::{Command, ExecResult, ExitStatus, Limits, Phase, Replica, ReplicaPodId, Sandbox};
use boneli_replica_toml::{LoadPolicy, ReplicaPods, load};

use super::redact::Out;
use super::twenty_checks::{Memory, sampled};
use super::{
    Held, Pods, Scratch, image_store, linux_sandbox, operator, parts, platform, shim_copy,
};

/// The variable that names what a job measures.
const MODE: &str = "BONELI_TWENTY_MEASURE";

/// The run pods' `/tmp`: the shipped 1 GiB holds jest's cache and the
/// report of the unit suite; the integration suite adds the servers' data
/// directories and a second transform cache. Assumed, measured here.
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
        out.say(format!(
            "{what}: {:?} in {:.1} s; the pod held {} B at most, {} B of it unreclaimable \
             ({} samples); events {:?}; throttled {}",
            run.got.status,
            run.seconds,
            run.memory.current,
            run.memory.unreclaimable,
            run.memory.samples,
            run.memory.events,
            run.got.throttled
        ));
        for line in run.errors().lines() {
            out.say(format!("  stderr: {line}"));
        }
        let refusals = &run.got.refusals;
        if !refusals.complete {
            out.say("  the refusals' record is incomplete");
        }
        for r in &refusals.entries {
            out.say(format!(
                "  refused {} x {} ({}) {} by {:?} [{}]",
                r.count, r.syscall, r.arguments, r.errno, r.comm, r.row
            ));
        }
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
                "{what}: {:?}, not {status:?}\n{}",
                run.got.status,
                run.printed()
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
             echo;; esac; done; du -sk /tmp/boneli-services.*; \
             cat /tmp/boneli-services.*/*.err /tmp/boneli-services.*/*.out | cut -c1-240 | head -n 40'"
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

/// What `BONELI_TWENTY_MEASURE` names.
pub(super) fn measure() {
    let out = Out::plain();
    let mode = out.must(std::env::var(MODE), MODE);
    match mode.as_str() {
        "servers" => servers(&out),
        other => out.fail(format!("{MODE}: no measurement is called {other:?}")),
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

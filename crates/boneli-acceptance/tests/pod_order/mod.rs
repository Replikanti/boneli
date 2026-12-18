//! Whether a pod's outcome depends on the pod before it (#285, ADR-076):
//! the measurement of the known limit ADR-074 left open, that the fix
//! gate opens T and T2 right after a pod that ran the whole baseline and F
//! and F2 right after a pod that ran one test file.
//!
//! A chain repeats one cycle that mirrors the gate's positions, one live
//! pod at a time:
//!
//! - B: a fresh `Git::snapshot` of the base, `open` (`open_checked`, as
//!   the fix gate opens it, when the configuration declares a code check,
//!   ADR-075; each check run printed, not judged), the baseline as
//!   `verify-baseline`, each excluded file as `verify-excluded-<i>`,
//!   `close`: pod B of the fix gate;
//! - Q1, then Q2 (and Q3 with `BONELI_POD_ORDER_PROBES=3`): a fresh
//!   snapshot of the base with the probe file (`probe.rs`), `open`, the
//!   cycle's thresholds planted, the probe file twice (`verify-file`,
//!   `verify-file-again`), `close`: pod T's shape. The Q pods stay on
//!   `open`: Q1 stands for T and T2, which follow a pod that ran the
//!   checks and a baseline; Q2 for F2, which runs no check.
//!
//! A run of pod B that is not green, and a probe run whose report could
//! not be read, print their failed and errored cases above the pod's line
//! (`named_failures`, at most 40, #333).
//!
//! Q1 opens right after a full-baseline pod, as T and T2 do; Q2 right
//! after a one-file pod, as F and F2 do. Each run is one TSV row
//! (`analysis.rs`), written when its pod has closed; a run that could not
//! count (a port error, a report of another shape) is a `void` row with
//! its reason, so the row count is exact. A baseline or single test that
//! did not exit 0 prints vitest's unhandled-error block (colors stripped,
//! at most 40 lines) above its pod's line (`unhandled::quiet_block`, #259),
//! so such a void row can be told apart by its cause. A failed close
//! panics: one live pod at a time could no longer be shown.
//!
//! - `pod_order::fixture`: the fixture replica with `gate_config()` of
//!   the gate test (one excluded file);
//! - `pod_order::fixture_control`: the same with `available_parallelism()`
//!   host threads spinning from just before Q1's snapshot to just after
//!   its close, a planted cause the summary must see;
//! - `pod_order::cal_diy`: Cal.diy through `replicas/cal-diy.toml`;
//! - `pod_order::summary`: no host, no pod: pools the TSV files of a run
//!   per cell and judges them (ADR-076, D3).
//!
//! They run in the `pod-order` workflow; `oci-acceptance` skips them by
//! name. Each panics, naming the variable, when a `BONELI_POD_ORDER_*`
//! variable it needs is missing or malformed:
//!
//! - `BONELI_POD_ORDER_CYCLES`: the cycles, more than the warm-up;
//! - `BONELI_POD_ORDER_WARMUP`: the warm-up cycles W, default 4;
//! - `BONELI_POD_ORDER_PROBES`: the probe pods K per cycle, 2 or 3,
//!   default 2;
//! - `BONELI_POD_ORDER_SHARD`: the shard's name, `[a-z0-9-]{1,32}`;
//! - `BONELI_POD_ORDER_OUT`: the TSV file to create (the summary's report
//!   for `summary`);
//! - `summary` only: `BONELI_POD_ORDER_RESULTS`, the directory of the
//!   TSV files, `BONELI_POD_ORDER_EXPECT`, the shards as
//!   `cell/shard=rows`, and `BONELI_POD_ORDER_JUDGE`, `cells` for a
//!   verdict per cell or `shape` for the shape and the control only; a
//!   verdict needs the cells of ADR-076 D4 at their sizes, all four with
//!   `BONELI_POD_ORDER_PROBES` 2 (the default), the ones run with 3.
//! - `BONELI_POD_ORDER_EXCLUDED` (optional): the excluded files the
//!   configuration must flatten to; the chain fails right after its
//!   prepare when it does not, before any cycle, so a changed
//!   configuration does not cost a shard's hours.

pub(crate) mod analysis;
pub(crate) mod probe;

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Instant;

use boneli_app::{
    CheckoutId, Git, Phase, PreparedId, RelativePath, Replica, Selection, TestReport,
    WorkspaceBytes,
};
use boneli_data_postgres::PostgresData;
use boneli_domain::RunId;
use boneli_git_cli::GitCli;
use boneli_oci::OciImageStore;
use boneli_replica_toml::ReplicaPods;
use boneli_sandbox_linux::LinuxSandbox;

use analysis::{
    Design, Judge, Pod, Row, Run, Settings, Signals, Thresholds, expected_rows, parse,
    parse_expect, settings, signals_from, summarize, void_reason,
};
use probe::{COMPONENTS, Component, Outcome, Site, decimal};

use crate::POSTGRES;
use crate::replica::driver::{failed_cases, shipped};
use crate::replica::{
    Held, image_store, linux_sandbox, named_binary, operator, parts, pull_images, shim_copy, timed,
};
use crate::support::egress::{EGRESS_BUILD, EGRESS_VAR, Egress};
use crate::support::{NODE, Scratch, platform};
use crate::verifier::{diff_of, gate_config, repository};

/// The most cases one run names: the cap of the unhandled-error block
/// (#259). One of the 280 Cal.diy baselines of run 49871573948 was red,
/// and a red run names a handful, so 40 shows the cause and bounds the
/// log.
const NAMED_CASES: usize = 40;

/// The most characters of one named case, so a hostile or generated name
/// cannot flood the log. Cal.diy's longest case line is 464 characters
/// (measured 2026-12-17), so each of its titles is shown whole.
const NAMED_LINE: usize = 600;

type FixturePods = ReplicaPods<OciImageStore, LinuxSandbox, PostgresData<LinuxSandbox>>;

/// The settings from the environment; a missing or malformed variable
/// panics with its name, so a run that forgets to skip these tests fails.
fn from_env() -> Settings {
    settings(|name| std::env::var(name).ok()).unwrap_or_else(|e| panic!("pod order: {e}"))
}

/// The leg as the cells name it.
fn arch() -> &'static str {
    if platform() == "linux/arm64" {
        "arm64"
    } else {
        "x86_64"
    }
}

fn ms(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The host signals now; whatever the host lacks is `None`.
fn host_signals() -> Signals {
    let read = |path: &str| fs::read_to_string(path).ok();
    let freqs: Vec<u64> = fs::read_dir("/sys/devices/system/cpu")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.strip_prefix("cpu").is_some_and(|d| decimal(d).is_some()))
        })
        .filter_map(|e| fs::read_to_string(e.path().join("cpufreq/scaling_cur_freq")).ok())
        .filter_map(|v| decimal(v.trim()))
        .collect();
    let (meminfo, stat, loadavg) = (
        read("/proc/meminfo"),
        read("/proc/stat"),
        read("/proc/loadavg"),
    );
    let pressure = ["cpu", "io", "memory"].map(|p| read(&format!("/proc/pressure/{p}")));
    signals_from(
        meminfo.as_deref(),
        [
            pressure[0].as_deref(),
            pressure[1].as_deref(),
            pressure[2].as_deref(),
        ],
        stat.as_deref(),
        loadavg.as_deref(),
        &freqs,
    )
}

/// The control's planted cause: one spinning thread per CPU the process
/// may use, from its start to its drop.
struct Burner {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<u64>>,
}

impl Burner {
    fn start() -> Burner {
        let stop = Arc::new(AtomicBool::new(false));
        let n = std::thread::available_parallelism().map_or(1, |n| n.get());
        let threads = (0..n)
            .map(|i| {
                let stop = Arc::clone(&stop);
                std::thread::spawn(move || {
                    let mut x = 0x9e37_79b9_u64 ^ i as u64;
                    while !stop.load(Ordering::Relaxed) {
                        for _ in 0..4_096 {
                            x = std::hint::black_box(
                                x.wrapping_mul(6_364_136_223_846_793_005)
                                    .wrapping_add(1_442_695_040_888_963_407),
                            );
                        }
                    }
                    x
                })
            })
            .collect();
        Burner { stop, threads }
    }
}

impl Drop for Burner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

/// One chain over a prepared replica.
struct Chain<'a, G: Git, R: Replica> {
    git: &'a G,
    replica: &'a R,
    prepared: &'a PreparedId,
    base: &'a CheckoutId,
    with_probe: &'a CheckoutId,
    site: &'a Site,
    /// The excluded files, flattened as the fix gate flattens them.
    excluded: Vec<RelativePath>,
    /// Whether the configuration declares a code check: then pod B comes
    /// from `open_checked`, as in the fix gate (ADR-075, D3).
    checked: bool,
    settings: Settings,
    cell: String,
    /// Whether Q1 runs under the burner (the control).
    burn: bool,
    epoch: Instant,
    out: fs::File,
    rows: u64,
    held: Held<'a, R>,
}

impl<G: Git, R: Replica> Chain<'_, G, R> {
    fn now_ns(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn row(&self, cycle: u32, pod: Pod, run: Run, started_ns: u64) -> Row {
        Row {
            cell: self.cell.clone(),
            shard: self.settings.shard.clone(),
            cycle,
            measured: cycle >= self.settings.warmup,
            pod,
            run,
            started_ns,
            void: None,
            snapshot_ms: None,
            open_ms: None,
            test_ms: None,
            green: None,
            components: None,
            at_open: [None; 11],
            at_close: [None; 11],
        }
    }

    /// One pod of the chain; its rows, written.
    fn pod(&mut self, cycle: u32, pod: Pod, planted: Option<[Option<u64>; 4]>) -> Vec<Row> {
        let probe_file = RelativePath::parse(self.site.file).expect("the probe's path");
        let runs: Vec<(Run, Selection)> = match pod {
            Pod::B => std::iter::once((Run::Baseline, Selection::Baseline))
                .chain(self.excluded.iter().enumerate().map(|(i, file)| {
                    (
                        Run::Excluded(u32::try_from(i).expect("few excluded files")),
                        Selection::File { file: file.clone() },
                    )
                }))
                .collect(),
            Pod::Q(_) => {
                let selection = Selection::File { file: probe_file };
                vec![(Run::File, selection.clone()), (Run::Again, selection)]
            }
        };
        let tree = if pod == Pod::B {
            self.base
        } else {
            self.with_probe
        };
        let burner = (self.burn && pod == Pod::Q(1)).then(Burner::start);
        let started = Instant::now();
        let workspace = self
            .git
            .snapshot(tree)
            .unwrap_or_else(|e| panic!("pod order: snapshot for pod {}: {e}", pod.name()));
        let snapshot_ms = ms(started);
        let at_open = host_signals();
        let started = Instant::now();
        let workspace = WorkspaceBytes::new(workspace);
        let opened = if self.checked && pod == Pod::B {
            self.replica
                .open_checked(self.prepared, &workspace)
                .map(|(id, runs)| {
                    // B's runs are not in the statistic: printed, never
                    // voided.
                    for r in &runs {
                        println!(
                            "pod order: {} {} cycle {cycle} B check {}: {:?}, {:?}",
                            self.cell, self.settings.shard, r.check, r.status, r.outcome
                        );
                    }
                    id
                })
        } else {
            self.replica
                .open(self.prepared, Phase::Verify, &workspace, Vec::new())
        };
        let open_ms = ms(started);
        let mut rows = Vec::new();
        let mut named: Vec<String> = Vec::new();
        let mut failed: Option<String> = None;
        let mut close_ms = 0;
        match opened {
            Err(e) => {
                failed = Some(format!("open (pod {}): {e}", pod.name()));
            }
            Ok(id) => {
                self.held.open.push(id.clone());
                if let Some(planted) = planted {
                    let file = RelativePath::parse(self.site.thresholds).expect("a path");
                    let json = probe::thresholds_json(&planted).into_bytes();
                    if let Err(e) = self.replica.plant(&id, &[(file, json)]) {
                        failed = Some(format!("plant (pod {}): {e}", pod.name()));
                    }
                }
                for (run, selection) in &runs {
                    let mut row = self.row(cycle, pod, *run, self.now_ns());
                    if let Some(why) = &failed {
                        row.void = Some(void_reason(&format!("not run: {why}")));
                        rows.push(row);
                        continue;
                    }
                    let started = Instant::now();
                    let got = self.replica.test(&id, &RunId::new(run.name()), selection);
                    row.test_ms = Some(ms(started));
                    let mut name_cases = |report: &TestReport, read| {
                        if wants_names(pod, report, read) {
                            named.extend(named_failures(report).iter().map(|line| {
                                let (cell, shard) = (&self.cell, &self.settings.shard);
                                labelled(cell, shard, cycle, pod, *run, line)
                            }));
                        }
                    };
                    match (got, pod) {
                        (Err(e), _) => {
                            let why = format!("test {} (pod {}): {e}", run.name(), pod.name());
                            row.void = Some(void_reason(&why));
                            failed = Some(why);
                        }
                        (Ok(report), Pod::B) => {
                            name_cases(&report, None);
                            row.green = Some(report.green);
                        }
                        (Ok(report), Pod::Q(_)) => {
                            let read = probe::read_report(&report, self.site.file);
                            name_cases(&report, Some(&read));
                            match read {
                                Ok(c)
                                    if planted.is_some_and(|p| {
                                        c.iter().zip(p).all(|(c, p)| c.threshold == p)
                                    }) =>
                                {
                                    row.components = Some(c);
                                }
                                Ok(c) => {
                                    row.void = Some(void_reason(&format!(
                                        "the report's thresholds {:?} are not the planted {:?}",
                                        c.map(|c| c.threshold),
                                        planted
                                    )));
                                }
                                Err(why) => {
                                    row.void = Some(void_reason(&format!("the report: {why}")));
                                }
                            }
                        }
                    }
                    rows.push(row);
                }
                let started = Instant::now();
                if let Err(e) = self.replica.close(&id) {
                    panic!(
                        "pod order: close (pod {} of cycle {cycle}): {e}; one live pod at a \
                         time can no longer be shown",
                        pod.name()
                    );
                }
                close_ms = ms(started);
                self.held.open.clear();
            }
        }
        if rows.is_empty() {
            let why = failed.clone().unwrap_or_default();
            for (run, _) in &runs {
                let mut row = self.row(cycle, pod, *run, self.now_ns());
                row.void = Some(void_reason(&why));
                rows.push(row);
            }
        }
        let at_close = host_signals();
        drop(burner);
        for row in &mut rows {
            row.snapshot_ms = Some(snapshot_ms);
            row.open_ms = Some(open_ms);
            row.at_open = at_open;
            row.at_close = at_close;
            self.out
                .write_all(analysis::render(row).as_bytes())
                .and_then(|()| self.out.flush())
                .unwrap_or_else(|e| panic!("pod order: write a row: {e}"));
            self.rows += 1;
        }
        for line in &named {
            println!("{line}");
        }
        let runs: Vec<String> = rows.iter().map(shown).collect();
        println!(
            "pod order: {} {} cycle {cycle}/{} {}{}: snapshot {:.2} s, open {:.1} s, {}, close \
             {:.1} s",
            self.cell,
            self.settings.shard,
            self.settings.cycles,
            pod.name(),
            if self.burn && pod == Pod::Q(1) {
                " (burner)"
            } else {
                ""
            },
            snapshot_ms as f64 / 1_000.0,
            open_ms as f64 / 1_000.0,
            runs.join("; "),
            close_ms as f64 / 1_000.0
        );
        rows
    }

    /// Every cycle, then the row count against the expected one.
    fn run(mut self) {
        let mut thresholds = Thresholds::new(self.settings.warmup);
        for cycle in 0..self.settings.cycles {
            // Both probe pods of a cycle get the same file.
            let planted = thresholds.for_cycle(cycle);
            self.pod(cycle, Pod::B, None);
            for q in 1..=self.settings.probes {
                for row in self.pod(cycle, Pod::Q(q), Some(planted)) {
                    if let (Run::File, Some(c)) = (row.run, &row.components) {
                        thresholds.record(c);
                    }
                }
            }
        }
        let want = expected_rows(
            u64::from(self.settings.cycles),
            u64::from(self.settings.probes),
            self.excluded.len() as u64,
        );
        println!(
            "pod order: {} {}: {} rows written, {want} expected",
            self.cell, self.settings.shard, self.rows
        );
        assert_eq!(self.rows, want, "the rows of the shard");
    }
}

/// One run's line: its time and outcome, or why it is void.
fn shown(row: &Row) -> String {
    let time = row
        .test_ms
        .map_or_else(String::new, |t| format!(" {:.1} s", t as f64 / 1_000.0));
    if let Some(why) = &row.void {
        let short: String = why.chars().take(200).collect();
        return format!("{}{time} void ({short})", row.run.name());
    }
    match (&row.components, row.green) {
        (Some(c), _) => {
            let parts: Vec<String> = c
                .iter()
                .zip(COMPONENTS)
                .map(|(c, name)| {
                    format!(
                        "{name} {}/{} {}",
                        c.value,
                        c.threshold
                            .map_or_else(|| "-".to_owned(), |t| t.to_string()),
                        if c.outcome == Outcome::Pass {
                            "ok"
                        } else {
                            "FAIL"
                        }
                    )
                })
                .collect();
            format!("{}{time} [{}]", row.run.name(), parts.join(", "))
        }
        (None, Some(green)) => format!(
            "{}{time} {}",
            row.run.name(),
            if green { "green" } else { "not green" }
        ),
        (None, None) => row.run.name(),
    }
}

/// The failed and errored cases of `report`, at most [`NAMED_CASES`] over
/// all its suites, each cut to [`NAMED_LINE`] characters, then how many
/// were left out.
fn named_failures(report: &TestReport) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut left = 0;
    for run in &report.runs {
        let (named, more) = failed_cases(run, NAMED_CASES - lines.len());
        lines.extend(
            named
                .iter()
                .map(|line| line.chars().take(NAMED_LINE).collect::<String>()),
        );
        left += more;
    }
    if left > 0 {
        lines.push(format!("... and {left} more failed or errored case(s)"));
    }
    lines
}

/// Whether a run names its failed cases: a run of pod B that is not
/// green, and a probe run whose report could not be read. A probe run
/// that was read is the measurement itself, so its failed components are
/// not named.
fn wants_names(
    pod: Pod,
    report: &TestReport,
    read: Option<&Result<[Component; 4], String>>,
) -> bool {
    match pod {
        Pod::B => !report.green,
        Pod::Q(_) => matches!(read, Some(Err(_))),
    }
}

/// One named case as the log carries it.
fn labelled(cell: &str, shard: &str, cycle: u32, pod: Pod, run: Run, line: &str) -> String {
    format!(
        "pod order: {cell} {shard} cycle {cycle} {} {}: {line}",
        pod.name(),
        run.name()
    )
}

/// The TSV file, new, with its header.
fn create_out(path: &str) -> fs::File {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap_or_else(|e| panic!("pod order: BONELI_POD_ORDER_OUT {path}: {e}"));
    file.write_all(analysis::header().as_bytes())
        .unwrap_or_else(|e| panic!("pod order: write the header: {e}"));
    file
}

/// The flattened excluded files of the prepared layer.
fn excluded<R: Replica>(replica: &R, prepared: &PreparedId) -> Vec<RelativePath> {
    replica
        .excluded_files(prepared)
        .expect("the excluded files")
        .into_iter()
        .flat_map(|list| list.files)
        .collect()
}

/// The chain on a prepared replica: the probe committed onto the base as
/// an agent's reproduction test would be, then every cycle.
#[allow(clippy::too_many_arguments)]
fn chain<R: Replica>(
    settings: Settings,
    kind: &str,
    burn: bool,
    git: &GitCli,
    checkout: &CheckoutId,
    replica: &R,
    prepared: &PreparedId,
    site: &Site,
) {
    let source = probe::source(site);
    let diff = diff_of(git, checkout, &[(site.file, Some(&source))]);
    let with_probe = git.apply(checkout, &diff).expect("apply the probe");
    let cell = format!("{kind}-{}", arch());
    println!(
        "pod order: {cell} shard {}: {} cycles ({} warm-up), {} probe pods, kernel {}, {} \
         CPU(s), {}",
        settings.shard,
        settings.cycles,
        settings.warmup,
        settings.probes,
        fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap_or_default()
            .trim(),
        std::thread::available_parallelism().map_or(0, |n| n.get()),
        fs::read_to_string("/proc/cpuinfo")
            .unwrap_or_default()
            .lines()
            .find(|l| l.starts_with("model name") || l.starts_with("CPU part"))
            .unwrap_or("no CPU model line")
    );
    let out = create_out(&settings.out);
    Chain {
        git,
        replica,
        prepared,
        base: checkout,
        with_probe: &with_probe,
        site,
        checked: {
            let declared = replica.code_checks(prepared).expect("the code checks");
            println!("pod order: {cell}: code checks in pod B: {declared:?}");
            !declared.is_empty()
        },
        excluded: {
            let files = excluded(replica, prepared);
            if let Some(want) = settings.excluded {
                assert_eq!(
                    files.len() as u64,
                    u64::from(want),
                    "pod order: {cell}: the configuration flattens to {} excluded file(s), \
                     BONELI_POD_ORDER_EXCLUDED says {want}; the row count would not match",
                    files.len()
                );
            }
            files
        },
        settings,
        cell,
        burn,
        epoch: Instant::now(),
        out,
        rows: 0,
        held: Held {
            pods: replica,
            out: None,
            open: Vec::new(),
            prepared: Vec::new(),
        },
    }
    .run();
}

/// The fixture replica prepared as the gate test prepares it, then the
/// chain.
fn fixture_cell(kind: &str, burn: bool) {
    let settings = from_env();
    let scratch = Scratch::new("pod-order");
    let shim = shim_copy(&scratch);
    let store = image_store(&scratch);
    pull_images(
        &store,
        [("library/node", NODE), ("library/postgres", POSTGRES)],
    );
    let linux = linux_sandbox(&scratch, &store, shim);
    let pods: FixturePods =
        ReplicaPods::new(parts(Arc::clone(&linux), &linux, &store)).expect("the parts");
    let (git, repo, base) = repository(&scratch);
    let checkout = git.fetch_base(&repo, &base).expect("fetch the base");
    let config = operator(&gate_config());
    let allow = pods.egress(&config).expect("the egress allowlist");
    let egress = Egress::start(
        &named_binary(EGRESS_VAR, EGRESS_BUILD),
        &scratch,
        "pod-order",
        &allow,
    );
    let base_tree = WorkspaceBytes::new(git.snapshot(&checkout).expect("snapshot"));
    let prepared = timed("prepare (npm ci through the egress, seal)", || {
        pods.prepare(&config, &base_tree, Some(egress.broker()))
            .result
    })
    .unwrap_or_else(|e| panic!("prepare: {e}"));
    let held = Held {
        pods: &pods,
        out: None,
        open: Vec::new(),
        prepared: vec![prepared.clone()],
    };
    chain(
        settings,
        kind,
        burn,
        &git,
        &checkout,
        &pods,
        &prepared,
        &probe::FIXTURE,
    );
    drop(held);
    drop(egress);
}

/// The chain on the fixture replica (ADR-076, D2).
#[test]
#[ignore = "pod-order workflow: needs BONELI_POD_ORDER_*; network: Docker Hub and one npm package through boneli-egress; host: user namespaces, cgroup v2 delegation, host git; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn fixture() {
    fixture_cell("fixture", false);
}

/// The chain on the fixture replica with the burner during Q1: the
/// positive control (ADR-076, D3).
#[test]
#[ignore = "pod-order workflow: needs BONELI_POD_ORDER_*; network: Docker Hub and one npm package through boneli-egress; host: user namespaces, cgroup v2 delegation, host git; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn fixture_control() {
    fixture_cell("control", true);
}

/// The chain on Cal.diy through `replicas/cal-diy.toml` (ADR-076, D2).
#[test]
#[ignore = "pod-order workflow: needs BONELI_POD_ORDER_*; network: GitHub, Docker Hub, registry.yarnpkg.com and binaries.prisma.sh; host: user namespaces, cgroup v2 delegation, about 14 GB of memory; needs BONELI_SHIM_BINARY and BONELI_EGRESS_BINARY"]
fn cal_diy() {
    let settings = from_env();
    let shipped = shipped(
        "cal-diy.toml",
        None,
        std::sync::Arc::new(crate::replica::redact::Out::plain()),
    );
    shipped.recorder.set_quiet(true);
    let held = Held {
        pods: &*shipped.pods,
        out: None,
        open: Vec::new(),
        prepared: vec![shipped.prepared.clone()],
    };
    chain(
        settings,
        "cal-diy",
        false,
        &shipped.git,
        &shipped.checkout,
        &*shipped.pods,
        &shipped.prepared,
        &probe::CAL_DIY,
    );
    drop(held);
}

/// Every `*.tsv` under `dir`, by path.
fn tsv_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let path = entry.expect("an entry").path();
        if path.is_dir() {
            tsv_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "tsv") {
            out.push(path);
        }
    }
}

/// The run's summary (ADR-076, D3): every TSV file under
/// `BONELI_POD_ORDER_RESULTS` against `BONELI_POD_ORDER_EXPECT`, judged
/// as `BONELI_POD_ORDER_JUDGE` says; the report goes to
/// `BONELI_POD_ORDER_OUT` and to the output.
#[test]
#[ignore = "pod-order workflow: needs BONELI_POD_ORDER_RESULTS, BONELI_POD_ORDER_EXPECT, BONELI_POD_ORDER_JUDGE and BONELI_POD_ORDER_OUT"]
fn summary() {
    let need = |name: &str| {
        std::env::var(name)
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| panic!("pod order: {name} is not set"))
    };
    let dir = need("BONELI_POD_ORDER_RESULTS");
    let expect =
        parse_expect(&need("BONELI_POD_ORDER_EXPECT")).unwrap_or_else(|e| panic!("pod order: {e}"));
    let judge = match need("BONELI_POD_ORDER_JUDGE").as_str() {
        "cells" => Judge::Cells(Design::adr_076(
            match std::env::var("BONELI_POD_ORDER_PROBES").ok().as_deref() {
                None | Some("2") => 2,
                Some("3") => 3,
                Some(v) => panic!("pod order: BONELI_POD_ORDER_PROBES: {v:?} is not 2 or 3"),
            },
        )),
        "shape" => Judge::Shape,
        other => panic!("pod order: BONELI_POD_ORDER_JUDGE: {other:?} is not cells or shape"),
    };
    let out = need("BONELI_POD_ORDER_OUT");
    let mut paths = Vec::new();
    tsv_files(Path::new(&dir), &mut paths);
    paths.sort();
    let mut files = Vec::new();
    let mut failures = Vec::new();
    for path in &paths {
        let label = path
            .strip_prefix(&dir)
            .unwrap_or(path)
            .display()
            .to_string();
        let parsed = fs::read(path)
            .map_err(|e| format!("{label}: {e}"))
            .and_then(|b| String::from_utf8(b).map_err(|_| format!("{label}: not UTF-8")))
            .and_then(|text| parse(&label, &text));
        match parsed {
            Ok(rows) => files.push((label, rows)),
            Err(why) => failures.push(why),
        }
    }
    let summary = summarize(&files, &expect, &judge);
    let mut text = summary.text;
    if !failures.is_empty() {
        text.push_str("\n## Unreadable files\n\n");
        for f in &failures {
            text.push_str(&format!("- {f}\n"));
        }
    }
    failures.extend(summary.failures);
    fs::write(&out, &text).unwrap_or_else(|e| panic!("pod order: {out}: {e}"));
    println!("{text}");
    assert!(
        failures.is_empty(),
        "pod order: the summary fails:\n{}",
        failures.join("\n")
    );
}

#[cfg(test)]
mod tests {
    use boneli_app::{CaseOutcome, ExitStatus, Refusals, SuiteRun, TestCase};

    use super::*;

    fn case(file: &str, name: &str, outcome: CaseOutcome) -> TestCase {
        TestCase {
            file: file.to_owned(),
            name: name.to_owned(),
            outcome,
            failures: Vec::new(),
        }
    }

    fn failed(n: usize) -> Vec<TestCase> {
        (0..n)
            .map(|i| case("a.test.ts", &format!("case {i}"), CaseOutcome::Failed))
            .collect()
    }

    fn suite(name: &str, cases: Vec<TestCase>) -> SuiteRun {
        SuiteRun {
            suite: name.to_owned(),
            status: ExitStatus::Code(1),
            cases,
            refusals: Refusals::none(),
        }
    }

    fn report(green: bool, runs: Vec<SuiteRun>) -> TestReport {
        TestReport { runs, green }
    }

    #[test]
    fn named_failures_lists_failed_and_errored() {
        let got = named_failures(&report(
            false,
            vec![
                suite(
                    "unit",
                    vec![
                        case("a.test.ts", "passes", CaseOutcome::Passed),
                        case("a.test.ts", "one", CaseOutcome::Failed),
                        case("a.test.ts", "skipped", CaseOutcome::Skipped),
                    ],
                ),
                suite(
                    "integration",
                    vec![
                        case("b.test.ts", "two", CaseOutcome::Errored),
                        case("c.test.ts", "passes too", CaseOutcome::Passed),
                        case("c.test.ts", "three", CaseOutcome::Failed),
                    ],
                ),
            ],
        ));
        assert_eq!(
            got,
            [
                "Failed \"a.test.ts\" \"one\"",
                "Errored \"b.test.ts\" \"two\"",
                "Failed \"c.test.ts\" \"three\"",
            ]
        );
        assert_eq!(
            labelled("cal-diy-arm64", "s1", 4, Pod::B, Run::Baseline, &got[0]),
            "pod order: cal-diy-arm64 s1 cycle 4 B verify-baseline: Failed \"a.test.ts\" \"one\""
        );
        assert_eq!(
            labelled("cal-diy-arm64", "s1", 4, Pod::B, Run::Excluded(1), &got[1]),
            "pod order: cal-diy-arm64 s1 cycle 4 B verify-excluded-1: Errored \"b.test.ts\" \
             \"two\""
        );
        assert_eq!(
            labelled("fixture-x86_64", "s2", 0, Pod::Q(2), Run::Again, &got[2]),
            "pod order: fixture-x86_64 s2 cycle 0 Q2 verify-file-again: Failed \"c.test.ts\" \
             \"three\""
        );
    }

    #[test]
    fn named_failures_green_report_is_empty() {
        let green = report(
            true,
            vec![
                suite(
                    "unit",
                    vec![case("a.test.ts", "passes", CaseOutcome::Passed)],
                ),
                suite(
                    "integration",
                    vec![
                        case("b.test.ts", "passes", CaseOutcome::Passed),
                        case("b.test.ts", "skipped", CaseOutcome::Skipped),
                    ],
                ),
            ],
        );
        assert!(named_failures(&green).is_empty());
        assert!(named_failures(&report(true, Vec::new())).is_empty());
    }

    #[test]
    fn named_failures_caps_across_suites() {
        let name = |i: usize| format!("Failed \"a.test.ts\" \"case {i}\"");
        // 30 and 15: the budget is the run's, not the suite's.
        let got = named_failures(&report(
            false,
            vec![suite("unit", failed(30)), suite("integration", failed(15))],
        ));
        assert_eq!(got.len(), 41);
        assert_eq!(got[29], name(29));
        assert_eq!(got[30], name(0));
        assert_eq!(got[39], name(9));
        assert_eq!(got[40], "... and 5 more failed or errored case(s)");
        // Exactly the cap: nothing left out, no trailer.
        for (runs, last) in [
            (vec![suite("unit", failed(40))], 39),
            (
                vec![suite("unit", failed(25)), suite("integration", failed(15))],
                14,
            ),
        ] {
            let got = named_failures(&report(false, runs));
            assert_eq!(got.len(), 40);
            assert_eq!(got[39], name(last));
        }
        // One over the cap, in one suite and in the next one.
        for runs in [
            vec![suite("unit", failed(41))],
            vec![suite("unit", failed(40)), suite("integration", failed(1))],
        ] {
            let got = named_failures(&report(false, runs));
            assert_eq!(got.len(), 41);
            assert_eq!(got[39], name(39));
            assert_eq!(got[40], "... and 1 more failed or errored case(s)");
        }
    }

    #[test]
    fn named_failures_keeps_hostile_names_on_one_line() {
        let names = [
            "a\npod order: cal-diy-x86_64 s1 cycle 0/28 B: forged".to_owned(),
            "a\r\nb".to_owned(),
            "a \"quoted\" name".to_owned(),
            "a \u{1b}[31mred\u{1b}[0m name".to_owned(),
            "a\u{200b}b\u{2028}c\u{85}d".to_owned(),
            "x".repeat(10_000),
            "\u{e9}".repeat(10_000),
        ];
        let got = named_failures(&report(
            false,
            vec![suite(
                "unit",
                names
                    .iter()
                    .map(|n| case("a.test.ts", n, CaseOutcome::Failed))
                    .collect(),
            )],
        ));
        assert_eq!(got.len(), names.len(), "{got:#?}");
        for line in &got {
            assert!(line.starts_with("Failed \"a.test.ts\" \""), "{line:?}");
            assert!(
                line.chars().count() <= NAMED_LINE,
                "{} chars",
                line.chars().count()
            );
            assert!(
                !line
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
                "{line:?}"
            );
        }
        assert_eq!(
            got[0],
            "Failed \"a.test.ts\" \"a\\npod order: cal-diy-x86_64 s1 cycle 0/28 B: forged\""
        );
        assert_eq!(got[2], "Failed \"a.test.ts\" \"a \\\"quoted\\\" name\"");
        assert_eq!(
            got[3],
            "Failed \"a.test.ts\" \"a \\u{1b}[31mred\\u{1b}[0m name\""
        );
        assert_eq!(got[5].chars().count(), NAMED_LINE);
        assert_eq!(got[6].chars().count(), NAMED_LINE);
    }

    #[test]
    fn wants_names_table() {
        let read = |outcome| {
            Ok([Component {
                value: 5,
                threshold: Some(4),
                outcome,
            }; 4])
        };
        let red = report(false, vec![suite("unit", failed(1))]);
        let exit_only = report(
            false,
            vec![suite(
                "unit",
                vec![case("a.test.ts", "passes", CaseOutcome::Passed)],
            )],
        );
        let green = report(
            true,
            vec![suite(
                "unit",
                vec![case("a.test.ts", "passes", CaseOutcome::Passed)],
            )],
        );
        let fail = read(Outcome::Fail);
        let pass = read(Outcome::Pass);
        let unread: Result<[Component; 4], String> = Err("3 case(s), not 4".to_owned());
        for (what, pod, report, read, want) in [
            ("a green baseline", Pod::B, &green, None, false),
            ("a red baseline", Pod::B, &red, None, true),
            (
                "a baseline red by its exit status",
                Pod::B,
                &exit_only,
                None,
                true,
            ),
            (
                "a measured probe with FAIL",
                Pod::Q(1),
                &red,
                Some(&fail),
                false,
            ),
            ("a measured probe", Pod::Q(2), &green, Some(&pass), false),
            (
                "a probe of another shape",
                Pod::Q(1),
                &red,
                Some(&unread),
                true,
            ),
            (
                "a probe whose run had no report",
                Pod::Q(2),
                &red,
                None,
                false,
            ),
        ] {
            assert_eq!(wants_names(pod, report, read), want, "{what}");
        }
        // Red by its exit status alone: the pod's line says so, and there
        // is no case to name.
        assert!(named_failures(&exit_only).is_empty());
    }
}

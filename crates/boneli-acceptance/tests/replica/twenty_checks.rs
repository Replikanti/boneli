//! Twenty's own evidence of its code checks in the main pod (#291,
//! ADR-102): the lint's layers, the plants under oxfmt, what the checks
//! write and read, oxlint's print limit and the memory the checks hold. It
//! prints numbers and exit codes only, never a line of a tool's output
//! (ADR-077, D7, R1).

use std::collections::BTreeSet;
use std::time::Instant;

use boneli_app::ExitStatus;
use boneli_app::check_probe::Place;
use boneli_domain::CodeCheck;

use super::code_checks::ProbePlaces;
use super::driver::PodCheck;
use super::driver::pod_cgroups;
#[cfg(test)]
use super::redact::Out;
use super::twenty::{
    TRACE_HOOK, TRACE_LOG, config_like, covered, executed, plant, run_raw, sealed, sh,
    show_written, trace_log, variables,
};

/// The variable that points oxlint at tsgolint's launcher.
const TSGOLINT: (&str, &str) = (
    "OXLINT_TSGOLINT_PATH",
    "/workspace/boneli-lint/node_modules/oxlint-tsgolint/bin/tsgolint.js",
);

/// The most a pod's cgroups held while a call ran, sampled every 50 ms
/// from the runner's side: the largest `memory.current` and the largest
/// unreclaimable part, `anon` + `shmem` + `kernel` of `memory.stat`
/// (ADR-102 D5), and the `memory.events` counters the call added.
pub(super) struct Memory {
    pub(super) samples: u64,
    pub(super) current: u64,
    pub(super) unreclaimable: u64,
    /// `max`, `oom` and `oom_kill` added.
    pub(super) events: [u64; 3],
}

/// Runs `f`, sampling the pods' memory meanwhile.
pub(super) fn sampled<T>(f: impl FnOnce() -> T) -> (T, Memory) {
    use std::sync::atomic::{AtomicBool, Ordering};
    let read =
        |c: &std::path::Path, name: &str| std::fs::read_to_string(c.join(name)).unwrap_or_default();
    let stat = |text: &str, key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix(' ')))
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    let events = || {
        pod_cgroups()
            .iter()
            .map(|c| {
                let text = read(c, "memory.events");
                ["max", "oom", "oom_kill"].map(|k| stat(&text, k))
            })
            .fold([0u64; 3], |a, b| [a[0] + b[0], a[1] + b[1], a[2] + b[2]])
    };
    let before = events();
    let stop = AtomicBool::new(false);
    struct Stop<'a>(&'a AtomicBool);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let (got, (samples, current, unreclaimable)) = std::thread::scope(|s| {
        let sampler = s.spawn(|| {
            let (mut samples, mut current, mut unreclaimable) = (0u64, 0u64, 0u64);
            while !stop.load(Ordering::Relaxed) {
                for c in pod_cgroups() {
                    let text = read(&c, "memory.stat");
                    current = current.max(
                        read(&c, "memory.current")
                            .trim()
                            .parse::<u64>()
                            .unwrap_or(0),
                    );
                    unreclaimable = unreclaimable
                        .max(stat(&text, "anon") + stat(&text, "shmem") + stat(&text, "kernel"));
                }
                samples += 1;
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            (samples, current, unreclaimable)
        });
        let guard = Stop(&stop);
        let got = f();
        drop(guard);
        (got, sampler.join().unwrap_or((0, 0, 0)))
    });
    let after = events();
    (
        got,
        Memory {
            samples,
            current,
            unreclaimable,
            events: [
                after[0].saturating_sub(before[0]),
                after[1].saturating_sub(before[1]),
                after[2].saturating_sub(before[2]),
            ],
        },
    )
}

/// The server's package, the lint's working folder.
const SERVER: &str = "packages/twenty-server";

/// The variables and script of a declared check, as the gate runs it:
/// its program and literal arguments, and its environment.
fn declared(
    check: &PodCheck<'_>,
    which: CodeCheck,
) -> (String, Vec<String>, Vec<(String, String)>) {
    let spec = check
        .out
        .some(check.config.checks.get(which), &format!("[checks.{which}]"));
    let args: Vec<String> = spec.run.args.iter().filter_map(|a| a.literal()).collect();
    check.out.check(args.len() == spec.run.args.len(), || {
        format!("[checks.{which}] is literal")
    });
    (
        spec.run.program.clone(),
        args,
        variables(&spec.environment, ""),
    )
}

/// Writes `text` at `path` (from the workspace root) in pieces of at
/// most 60,000 bytes, under the kernel's 131,072-byte limit on one
/// argument: a drawn place holds up to 1 MiB (ADR-080).
fn put(check: &PodCheck<'_>, path: &str, text: &str) {
    let mut rest = text;
    let mut first = true;
    while first || !rest.is_empty() {
        let mut cut = rest.len().min(60_000);
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        let script = if first {
            "mkdir -p \"${1%/*}\" && printf '%s' \"$2\" >\"$1\""
        } else {
            "printf '%s' \"$2\" >>\"$1\""
        };
        sh(
            check,
            script,
            &[&format!("/workspace/{path}"), &rest[..cut]],
        );
        rest = &rest[cut..];
        first = false;
    }
}

/// Lines of `text` that name `path` at a line (`path:N:`), counted.
fn located(text: &str, path: &str) -> usize {
    text.lines()
        .filter(|l| {
            l.strip_prefix(path)
                .and_then(|r| r.strip_prefix(':'))
                .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
        })
        .count()
}

/// The lint's layers (#291, edge case 9), each alone on a file of ours:
/// oxlint's built-in `no-debugger`, tsgolint's
/// `typescript/no-floating-promises`, the plugin's
/// `twenty/no-miscased-acronym-in-identifier` and oxfmt on a mis-indented
/// line; each must exit 1 naming its rule (oxlint) or its file (oxfmt).
/// Prints, per file, the exit and how many lines name each of the three
/// rules, never a line.
fn oxlint_layers(check: &PodCheck<'_>) {
    let out = check.out;
    let (_, _, environment) = declared(check, CodeCheck::Lint);
    const DIR: &str = "src/boneli-layers";
    const RULES: [&str; 3] = [
        "eslint(no-debugger)",
        "typescript-eslint(no-floating-promises)",
        "twenty(no-miscased-acronym-in-identifier)",
    ];
    let files: [(&str, &str, Option<usize>); 4] = [
        ("debugger.ts", "debugger;\n", Some(0)),
        (
            "floating.ts",
            "const boneliTick = async (): Promise<void> => {};\n\nexport const boneliRun = (): void => {\n  boneliTick();\n};\n",
            Some(1),
        ),
        (
            "acronym.ts",
            "export const boneliProbeAPIClient = (): number => 1;\n",
            Some(2),
        ),
        (
            "indent.ts",
            "export const boneliIndent = (): number => {\n    return 1;\n};\n",
            None,
        ),
    ];
    for (name, text, _) in files {
        plant(check, &format!("{SERVER}/{DIR}/{name}"), text);
    }
    for (name, _, rule) in files {
        let file = format!("{DIR}/{name}");
        let script = match rule {
            Some(_) => format!(
                "cd {SERVER} && exec /usr/local/bin/node /workspace/node_modules/oxlint/bin/oxlint --type-aware --quiet --format=unix -c .oxlintrc.json {file}"
            ),
            None => format!(
                "cd {SERVER} && exec /usr/local/bin/node /workspace/node_modules/oxfmt/bin/oxfmt -c ../../.oxfmtrc.jsonc --check {file}"
            ),
        };
        let started = Instant::now();
        let (status, stdout, stderr) = run_raw(
            check,
            "/bin/sh",
            vec!["-c".to_owned(), script],
            environment.clone(),
            600_000,
        );
        let text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&stdout),
            String::from_utf8_lossy(&stderr)
        );
        let per_rule = RULES.map(|r| text.lines().filter(|l| l.contains(r)).count());
        let names = text.lines().filter(|l| l.contains(&file)).count();
        out.say(format!(
            "lint layer {name}: {status:?}, {:.1} s, lines naming {RULES:?}: {per_rule:?}, lines naming the file {names}",
            started.elapsed().as_secs_f64()
        ));
        out.check(status == ExitStatus::Code(1), || {
            format!("lint layer {name}: {status:?}, not Code(1)")
        });
        match rule {
            Some(k) => out.check(per_rule[k] >= 1, || {
                format!("lint layer {name}: {} not named", RULES[k])
            }),
            None => out.check(names >= 1, || {
                format!("lint layer {name}: the file not named")
            }),
        }
    }
    sh(
        check,
        "rm -r \"/workspace/$1\"",
        &[&format!("{SERVER}/{DIR}")],
    );
}

/// Whether a place lies under the server's `src` or `test`, which the
/// lint's `oxfmt --check` formats.
fn under_oxfmt(place: &Place) -> bool {
    ["src/", "test/"]
        .iter()
        .any(|d| place.path.as_str().starts_with(&format!("{SERVER}/{d}")))
}

/// `oxfmt --check` as the lint runs it, on these places with the text
/// `text` gives each: its status and how many of the places its output
/// names. The places get their base content back after.
fn oxfmt_on(
    check: &PodCheck<'_>,
    places: &[&Place],
    text: impl Fn(&Place) -> String,
) -> (ExitStatus, usize) {
    let (_, _, environment) = declared(check, CodeCheck::Lint);
    for place in places {
        put(check, place.path.as_str(), &text(place));
    }
    let relative: Vec<String> = places
        .iter()
        .map(|p| p.path.as_str()[SERVER.len() + 1..].to_owned())
        .collect();
    let mut args = vec![
        "-c".to_owned(),
        format!(
            "cd {SERVER} && exec /usr/local/bin/node /workspace/node_modules/oxfmt/bin/oxfmt -c ../../.oxfmtrc.jsonc --check \"$@\""
        ),
        "oxfmt".to_owned(),
    ];
    args.extend(relative.iter().cloned());
    let (status, stdout, _) = run_raw(check, "/bin/sh", args, environment, 600_000);
    let printed = String::from_utf8_lossy(&stdout);
    let named = relative
        .iter()
        .filter(|r| printed.contains(r.as_str()))
        .count();
    for place in places {
        put(check, place.path.as_str(), &place.content);
    }
    (status, named)
}

/// The plant of `check` appended as ADR-080 D2 wrote it before ADR-102
/// D9: without `;` in a file with no line ending in `;`.
fn planted_before_d9(content: &str, check: CodeCheck) -> String {
    let line_end = if content
        .find('\n')
        .is_some_and(|at| content[..at].ends_with('\r'))
    {
        "\r\n"
    } else {
        "\n"
    };
    let semicolons = content.split('\n').any(|l| l.trim_end().ends_with(';'));
    let kept = content.trim_end();
    let mut out = String::from(kept);
    if !kept.is_empty() {
        out.push_str(line_end);
        out.push_str(line_end);
    }
    out.push_str(&boneli_app::check_probe::plant_text(
        check, line_end, semicolons,
    ));
    out.push_str(line_end);
    out
}

/// ADR-080's plants, each alone, are formatted as oxfmt formats them
/// (#291, edge case 11): `oxfmt --check` exits 0 on them, so no plant
/// can read as a lint finding at a place oxlint does not read. First on
/// the probe's drawn places under the server's `src` and `test`; then on
/// every candidate there with no line ending in `;` (ADR-102 D9, review
/// run 1 of PR #379: an enum-only file, whose plant ADR-080 D2 wrote
/// without `;`, which oxfmt adds), where the plants as written before D9
/// must still be reported (exit 1, a file named) on the files whose plant
/// D9 changed, so the case is real. Counts only.
fn plants_are_formatting_neutral(check: &PodCheck<'_>, places: &ProbePlaces) {
    use boneli_app::check_probe::planted;
    let out = check.out;
    let formatted: Vec<&Place> = places.drawn.iter().filter(|p| under_oxfmt(p)).collect();
    out.say(format!(
        "plants and oxfmt: {} of {} drawn places under the server's src or test",
        formatted.len(),
        places.drawn.len()
    ));
    for which in [CodeCheck::Lint, CodeCheck::Typecheck] {
        if formatted.is_empty() {
            break;
        }
        let (status, named) = oxfmt_on(check, &formatted, |p| planted(&p.content, which));
        out.say(format!(
            "plants and oxfmt: the {which} plant on {} place(s): {status:?}, {named} named",
            formatted.len()
        ));
        out.check(status == ExitStatus::Code(0), || {
            format!("oxfmt reports the {which} plant: {status:?}, {named} place(s) named")
        });
    }
    let bare: Vec<&Place> = places
        .no_semicolon_line
        .iter()
        .filter(|p| under_oxfmt(p))
        .collect();
    out.check(!bare.is_empty(), || {
        "no candidate under the server's src or test without a line ending in `;`".to_owned()
    });
    for which in [CodeCheck::Lint, CodeCheck::Typecheck] {
        let changed: Vec<&Place> = bare
            .iter()
            .copied()
            .filter(|p| planted(&p.content, which) != planted_before_d9(&p.content, which))
            .collect();
        let (status, named) = oxfmt_on(check, &bare, |p| planted(&p.content, which));
        out.say(format!(
            "plants and oxfmt, files with no line ending in `;`: the {which} plant on {} \
             file(s), {} of them now with `;`: {status:?}, {named} named",
            bare.len(),
            changed.len()
        ));
        out.check(status == ExitStatus::Code(0), || {
            format!(
                "oxfmt reports the {which} plant in files with no line ending in `;`: \
                 {status:?}, {named} named"
            )
        });
        out.check(!changed.is_empty(), || {
            format!("the {which} plant changed in none of the files with no line ending in `;`")
        });
        if changed.is_empty() {
            continue;
        }
        // Not every one need be named: a file the server's ignore file
        // names is one the lint's oxfmt never checks either.
        let (before, named_before) =
            oxfmt_on(check, &changed, |p| planted_before_d9(&p.content, which));
        out.say(format!(
            "plants and oxfmt, the {which} plant as before ADR-102 D9 on those {}: \
             {before:?}, {named_before} named",
            changed.len()
        ));
        out.check(before == ExitStatus::Code(1) && named_before > 0, || {
            format!(
                "the {which} plant as before D9: {before:?}, {named_before} of {} named",
                changed.len()
            )
        });
    }
}

/// The lint's Node processes under the trace hook (#291, edge case 14):
/// every workspace path they load, read or look up and find lies in a
/// sealed tree or is a runner path (the lint's configuration paths among
/// them). Prints counts and screened paths.
fn lint_trace(check: &PodCheck<'_>) {
    let out = check.out;
    let (program, args, mut environment) = declared(check, CodeCheck::Lint);
    sh(
        check,
        "rm -f \"$2\" && printf '%s' \"$1\" > /tmp/boneli-trace.cjs",
        &[TRACE_HOOK, TRACE_LOG],
    );
    environment.push((
        "NODE_OPTIONS".to_owned(),
        "--require=/tmp/boneli-trace.cjs".to_owned(),
    ));
    environment.push(("BONELI_TRACE_STEP".to_owned(), "lint".to_owned()));
    let started = Instant::now();
    let (status, _, _) = run_raw(check, &program, args, environment, 1_800_000);
    let (lines, hooks, pids) = trace_log(check);
    let runner: Vec<String> = check
        .config
        .runner_paths()
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect();
    let ran = executed(&lines, |_| true);
    let read: BTreeSet<String> = lines
        .iter()
        .filter(|l| (l.kind == "read" || l.kind == "found") && !sealed(&l.path))
        .map(|l| l.path.clone())
        .filter(|p| !ran.contains(p))
        .collect();
    let written: BTreeSet<String> = check
        .added
        .iter()
        .filter_map(|p| core::str::from_utf8(p.as_bytes()).ok())
        .map(str::to_owned)
        .collect();
    let uncovered_ran: BTreeSet<String> = ran
        .iter()
        .filter(|p| !covered(p, &runner))
        .cloned()
        .collect();
    let uncovered_read: BTreeSet<String> = read
        .iter()
        .filter(|p| !covered(p, &runner) && config_like(p))
        .cloned()
        .collect();
    out.say(format!(
        "lint trace: {status:?} in {:.1} s, hooks {hooks:?}, {pids} process(es), {} executed and {} read or found outside the sealed trees",
        started.elapsed().as_secs_f64(),
        ran.len(),
        read.len()
    ));
    show_written(out, "lint trace: executed", &ran, &written);
    show_written(
        out,
        "lint trace: executed and not a runner path",
        &uncovered_ran,
        &written,
    );
    show_written(
        out,
        "lint trace: configuration-like files read or found and not a runner path",
        &uncovered_read,
        &written,
    );
    out.check(status == ExitStatus::Code(0), || {
        format!("lint trace: the lint on the base gave {status:?}")
    });
    out.check(pids > 0 && uncovered_ran.is_empty() && uncovered_read.is_empty(), || {
        format!(
            "lint trace: {pids} process(es) traced, {} executed and {} read outside the runner paths",
            uncovered_ran.len(),
            uncovered_read.len()
        )
    });
}

/// The checks write nothing into the workspace (#291, edge case 13):
/// after a marker, the lint (under the trace, [`lint_trace`]) and the
/// typecheck run; no workspace file outside `.git` is newer than the
/// marker and no `*.tsbuildinfo` lies outside `node_modules`.
fn checks_write_nothing(check: &PodCheck<'_>) {
    let out = check.out;
    sh(check, "touch /tmp/boneli-checks-mark && sleep 1", &[]);
    lint_trace(check);
    let (program, args, environment) = declared(check, CodeCheck::Typecheck);
    let started = Instant::now();
    let (status, _, _) = run_raw(check, &program, args, environment, 1_800_000);
    out.say(format!(
        "checks write nothing: the typecheck again {status:?} in {:.1} s",
        started.elapsed().as_secs_f64()
    ));
    let counts = sh(
        check,
        "cd /workspace && find . -path ./.git -prune -o -newer /tmp/boneli-checks-mark -print | wc -l && find . -path ./.git -prune -o -name '*.tsbuildinfo' -not -path '*/node_modules/*' -print | wc -l",
        &[],
    );
    let numbers: Vec<u64> = counts
        .split_whitespace()
        .filter_map(|n| n.parse().ok())
        .collect();
    out.say(format!(
        "checks write nothing: newer than the marker, build-info files outside node_modules: {numbers:?}"
    ));
    out.check(numbers == [0, 0], || {
        format!("the checks wrote into the workspace: {numbers:?}")
    });
}

/// oxlint's print limit (#291, edge case 15): the lint as declared on the
/// base plus a file of ours with 2,000 `debugger;` lines must name every
/// one of them; prints the output's size, the longest of those lines b
/// with its line end and N = floor(1,048,576 / b), the errors whose whole
/// output a red base keeps in an eighth of `output_bytes`.
fn oxlint_print_limit(check: &PodCheck<'_>) {
    let out = check.out;
    let path = format!("{SERVER}/src/boneli-limit/many.ts");
    plant(check, &path, &"debugger;\n".repeat(2_000));
    let (program, args, environment) = declared(check, CodeCheck::Lint);
    let started = Instant::now();
    let (status, stdout, stderr) = run_raw(check, &program, args, environment, 1_800_000);
    let text = String::from_utf8_lossy(&stdout);
    let named = located(&text, &path);
    let b = text
        .lines()
        .filter(|l| l.starts_with(&format!("{path}:")))
        .map(|l| l.len() + 1)
        .max()
        .unwrap_or(0);
    let n = 1_048_576 / b.max(1);
    out.say(format!(
        "oxlint print limit: {status:?} in {:.1} s, stdout {} B, stderr {} B, {named} of 2000 located lines, b {b} B, N {n}",
        started.elapsed().as_secs_f64(),
        stdout.len(),
        stderr.len()
    ));
    out.check(status == ExitStatus::Code(1) && named == 2_000, || {
        format!("oxlint print limit: {status:?}, {named} of 2000")
    });
    sh(
        check,
        "rm -r \"/workspace/$1\"",
        &[&format!("{SERVER}/src/boneli-limit")],
    );
}

/// The memory each check holds (#291, ADR-102 D5): each declared check
/// once more on the base, its pod's memory sampled; the largest
/// unreclaimable part times 1.4 must fit `[limits.run] memory_bytes`,
/// and the run must add no `max`, `oom` or `oom_kill` event. Prints the
/// samples, the largest `memory.current` and unreclaimable part, and the
/// check's exit and time.
fn checks_memory(check: &PodCheck<'_>) {
    let out = check.out;
    let limit = check.config.run_limits.memory_bytes;
    for which in [CodeCheck::Lint, CodeCheck::Typecheck] {
        let (program, args, environment) = declared(check, which);
        let started = Instant::now();
        let ((status, _, _), memory) =
            sampled(|| run_raw(check, &program, args, environment, 1_800_000));
        let margin = memory.unreclaimable.saturating_mul(14) / 10;
        out.say(format!(
            "checks memory: {which} {status:?} in {:.1} s; {} samples, memory.current up to {} B, unreclaimable up to {} B (x 1.4 = {margin} B of {limit} B); max +{} oom +{} oom_kill +{}",
            started.elapsed().as_secs_f64(),
            memory.samples,
            memory.current,
            memory.unreclaimable,
            memory.events[0],
            memory.events[1],
            memory.events[2]
        ));
        out.check(
            memory.samples > 0
                && memory.unreclaimable > 0
                && margin <= limit
                && memory.events == [0, 0, 0],
            || {
                format!(
                    "checks memory: {which}: unreclaimable {} B x 1.4 over {limit} B, or events {:?}",
                    memory.unreclaimable, memory.events
                )
            },
        );
    }
}

/// Twenty's own evidence of its checks, last in the main pod (#291,
/// ADR-102): the lint's layers, the plants under oxfmt, the checks'
/// writes with the lint's trace, oxlint's print limit and the checks'
/// memory.
pub(super) fn evidence(check: &PodCheck<'_>, places: &ProbePlaces) {
    checks_memory(check);
    oxlint_layers(check);
    plants_are_formatting_neutral(check, places);
    checks_write_nothing(check);
    oxlint_print_limit(check);
}

/// `replicas/twenty.toml`, loaded as the operator's.
#[cfg(test)]
fn shipped(out: &Out) -> boneli_replica_toml::Config {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../replicas/twenty.toml");
    let text = out.must(std::fs::read_to_string(&path), "twenty.toml");
    out.must(
        boneli_replica_toml::load(
            &super::operator(&text),
            &boneli_replica_toml::LoadPolicy::default(),
        ),
        "twenty.toml loads",
    )
}

/// A variable of a configuration's environment, as the program gets it.
#[cfg(test)]
fn variable(environment: &boneli_replica_toml::config::Environment, name: &str) -> Option<String> {
    environment
        .0
        .iter()
        .find(|(n, _)| n == name)
        .and_then(|(_, v)| v.literal())
}

/// The lint's script exits as ADR-102 D1 maps the tools' exits, with
/// `node` replaced by a stub under `sh` (dash on CI): oxlint first, then
/// oxfmt from the server's package, each 0 or 1 adding to the result and
/// any other exit ending the script with it, oxfmt never starting after
/// one. oxlint killed by SIGKILL is 137.
#[test]
fn twenty_check_scripts_map_exit_codes() {
    let out = Out::plain();
    let config = shipped(&out);
    let lint = out.some(config.checks.lint.as_ref(), "[checks.lint]");
    out.check(lint.run.program == "/bin/sh", || {
        format!("{:?}", lint.run.program)
    });
    let script = out.some(lint.run.args.get(1).and_then(|a| a.literal()), "the script");
    out.check(!script.contains('{') && !script.contains('}'), || {
        "a brace in the lint script".to_owned()
    });
    let dir = std::env::temp_dir().join(format!("boneli-twenty-lint-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    out.must(
        std::fs::create_dir_all(dir.join("packages/twenty-server")),
        "the stub's folder",
    );
    let stub = dir.join("node");
    out.must(
        std::fs::write(
            &stub,
            "#!/bin/sh\ncase $1 in\n*/oxlint) c=$OXLINT; printf 'src/a.ts:1:1: x\\ntest/b.ts:2:3: y\\nFound 2 errors\\n' ;;\n*/oxfmt) c=$OXFMT ;;\n*) exit 99 ;;\nesac\necho \"${1##*/}\" >>\"$STUB_LOG\"\n[ \"$c\" = kill ] && kill -9 $$\nexit $c\n",
        ),
        "the stub",
    );
    out.must(
        std::process::Command::new("chmod")
            .arg("755")
            .arg(&stub)
            .status(),
        "chmod",
    );
    // The script's own output file, in the test's folder.
    out.check(script.contains("/tmp/boneli-lint-output"), || {
        "the script's output file".to_owned()
    });
    let script = script
        .replace("/usr/local/bin/node", &stub.to_string_lossy())
        .replace(
            "/tmp/boneli-lint-output",
            &dir.join("lint-output").to_string_lossy(),
        );
    let log = dir.join("log");
    for (oxlint, oxfmt, want, oxfmt_ran) in [
        ("0", "0", 0, true),
        ("1", "0", 1, true),
        ("0", "1", 1, true),
        ("1", "1", 1, true),
        ("2", "0", 2, false),
        ("0", "2", 2, true),
        ("1", "2", 2, true),
        ("kill", "0", 137, false),
    ] {
        let _ = std::fs::remove_file(&log);
        let got = out.must(
            std::process::Command::new("sh")
                .arg("-c")
                .arg(&script)
                .current_dir(&dir)
                .env("OXLINT", oxlint)
                .env("OXFMT", oxfmt)
                .env("STUB_LOG", &log)
                .output(),
            "sh",
        );
        let status = got.status;
        // oxlint's file names from the package's folder come out from the
        // workspace root, where the gate's output names look (ADR-091 D2).
        let printed = String::from_utf8_lossy(&got.stdout);
        if oxlint != "kill" {
            out.check(
                printed.starts_with(
                    "packages/twenty-server/src/a.ts:1:1: x\npackages/twenty-server/test/b.ts:2:3: y\nFound 2 errors\n",
                ),
                || format!("({oxlint}, {oxfmt}): printed {printed:?}"),
            );
        }
        let ran = std::fs::read_to_string(&log).unwrap_or_default();
        out.check(status.code() == Some(want), || {
            format!("({oxlint}, {oxfmt}): {status:?}, want {want}")
        });
        out.check(ran.contains("oxfmt") == oxfmt_ran, || {
            format!("({oxlint}, {oxfmt}): ran {ran:?}")
        });
        out.check(ran.starts_with("oxlint"), || {
            format!("({oxlint}, {oxfmt}): ran {ran:?}")
        });
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// oxlint-tsgolint is pinned (ADR-102 D2): the tools step installs
/// exactly oxlint-tsgolint 0.16.0 from a lockfile whose every package has
/// a sha512 integrity, the two Linux packages among them with the
/// registry's values; the lint points oxlint at its launcher, and the
/// folder is a configuration path of the lint, so a fix cannot change it.
#[test]
fn lint_tools_are_pinned() {
    let out = Out::plain();
    let config = shipped(&out);
    let step = out.some(
        config
            .prepare
            .steps
            .iter()
            .find(|s| variable(&s.environment, "LINT_LOCK").is_some()),
        "the lint tools step",
    );
    let json = |name: &str| {
        let text = out.some(variable(&step.environment, name), name);
        let limits = out.must(boneli_json::Limits::new(1 << 16, 16, 1 << 12), "limits");
        out.must(boneli_json::parse(text.as_bytes(), &limits), name)
    };
    let package = json("LINT_PACKAGE");
    let dependencies = out.some(
        package.get("dependencies").and_then(|d| d.as_object()),
        "dependencies",
    );
    out.check(
        dependencies.len() == 1
            && dependencies.get("oxlint-tsgolint").and_then(|v| v.as_str()) == Some("0.16.0"),
        || "the package's dependencies".to_owned(),
    );
    let lock = json("LINT_LOCK");
    let packages = out.some(lock.get("packages").and_then(|p| p.as_object()), "packages");
    out.check(packages.len() == 8, || {
        format!("{} packages", packages.len())
    });
    for key in packages.keys().filter(|k| !k.is_empty()) {
        let entry = out.some(packages.get(key), key);
        out.check(
            entry.get("version").and_then(|v| v.as_str()) == Some("0.16.0")
                && entry
                    .get("integrity")
                    .and_then(|v| v.as_str())
                    .is_some_and(|i| i.starts_with("sha512-")),
            || format!("{key}: version and integrity"),
        );
    }
    for (key, integrity) in [
        (
            "node_modules/oxlint-tsgolint",
            "sha512-4RuJK2jP08XwqtUu+5yhCbxEauCm6tv2MFHKEMsjbosK2+vy5us82oI3VLuHwbNyZG7ekZA26U2LLHnGR4frIA==",
        ),
        (
            "node_modules/@oxlint-tsgolint/linux-x64",
            "sha512-XQSwVUsnwLokMhe1TD6IjgvW5WMTPzOGGkdFDtXWQmlN2YeTw94s/NN0KgDrn2agM1WIgAenEkvnm0u7NgwEyw==",
        ),
        (
            "node_modules/@oxlint-tsgolint/linux-arm64",
            "sha512-MPfqRt1+XRHv9oHomcBMQ3KpTE+CSkZz14wUxDQoqTNdUlV0HWdzwIE9q65I3D9YyxEnqpM7j4qtDQ3apqVvbQ==",
        ),
    ] {
        out.check(
            packages
                .get(key)
                .and_then(|e| e.get("integrity"))
                .and_then(|v| v.as_str())
                == Some(integrity),
            || format!("{key}: integrity"),
        );
    }
    let script = out.some(step.run.args.get(1).and_then(|a| a.literal()), "the script");
    out.check(
        script.starts_with("mkdir boneli-lint && ")
            && script.contains(" ci --ignore-scripts ")
            && script.contains("--registry https://registry.yarnpkg.com/"),
        || format!("the tools step: {script}"),
    );
    let lint = out.some(config.checks.lint.as_ref(), "[checks.lint]");
    out.check(
        variable(&lint.environment, TSGOLINT.0).as_deref() == Some(TSGOLINT.1),
        || "the lint's OXLINT_TSGOLINT_PATH".to_owned(),
    );
    out.check(
        lint.config_paths
            .iter()
            .any(|p| p.as_str() == "boneli-lint"),
        || "boneli-lint is no configuration path of the lint".to_owned(),
    );
    out.check(
        variable(&lint.environment, "GOMEMLIMIT").as_deref() == Some("2GiB")
            && config.run_limits.memory_bytes == 14 << 30,
        || "the lint's GOMEMLIMIT and the run pods' 14 GiB (ADR-102 D5)".to_owned(),
    );
}

/// semver's declarations (#291, ADR-102 D6): @types/semver 7.7.1, the
/// version Twenty's lockfile resolves, alone in an npm lockfile with the
/// registry's sha512 integrity, installed in /tmp and copied into the
/// install's `@types` only when the install lacks it.
#[test]
fn semver_types_are_pinned() {
    let out = Out::plain();
    let config = shipped(&out);
    let step = out.some(
        config
            .prepare
            .steps
            .iter()
            .find(|s| variable(&s.environment, "TYPES_LOCK").is_some()),
        "the types step",
    );
    let json = |name: &str| {
        let text = out.some(variable(&step.environment, name), name);
        let limits = out.must(boneli_json::Limits::new(1 << 16, 16, 1 << 12), "limits");
        out.must(boneli_json::parse(text.as_bytes(), &limits), name)
    };
    let package = json("TYPES_PACKAGE");
    let dependencies = out.some(
        package.get("dependencies").and_then(|d| d.as_object()),
        "dependencies",
    );
    out.check(
        dependencies.len() == 1
            && dependencies.get("@types/semver").and_then(|v| v.as_str()) == Some("7.7.1"),
        || "the package's dependencies".to_owned(),
    );
    let lock = json("TYPES_LOCK");
    let packages = out.some(lock.get("packages").and_then(|p| p.as_object()), "packages");
    let entry = out.some(packages.get("node_modules/@types/semver"), "@types/semver");
    out.check(
        packages.len() == 2
            && entry.get("version").and_then(|v| v.as_str()) == Some("7.7.1")
            && entry.get("integrity").and_then(|v| v.as_str())
                == Some("sha512-FmgJfu+MOcQ370SD0ev7EI8TlCAfKYU+B4m5T3yXc1CiRN94g/SZPtsCkk506aUDtlMnFZvasDwHHUcZUEaYuA=="),
        || "@types/semver: version and integrity".to_owned(),
    );
    let script = out.some(step.run.args.get(1).and_then(|a| a.literal()), "the script");
    out.check(
        script.starts_with("mkdir /tmp/boneli-types && ")
            && script.contains(" ci --ignore-scripts ")
            && script.contains("--registry https://registry.yarnpkg.com/")
            && script.contains(" && test ! -e /workspace/node_modules/@types/semver && ")
            && script
                .ends_with(" node_modules/@types/semver /workspace/node_modules/@types/semver"),
        || format!("the types step: {script}"),
    );
}

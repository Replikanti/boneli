//! The format's code checks (#233, ADR-075 D1, D4): `[checks.lint]` and
//! `[checks.typecheck]`, read as strictly as every other table.

use boneli_app::{Adoption, CodeCheck, ImageOrigin, ReplicaConfig, ReplicaError};

use crate::config::{Config, LoadPolicy, load};
use crate::render::adopt;
use crate::tests::{VALID, agent_valid, valid_max_command, valid_policy};

/// A lint check as the shipped files would write it.
const LINT: &str = r#"

[checks.lint]
run = ["/bin/sh", "-c", "cd /workspace && exec node node_modules/@biomejs/biome/bin/biome lint ."]
failure_exit = 1
after_setup = false
wall_ms = 600000
output_bytes = 8388608
environment = { NODE_OPTIONS = "--max-old-space-size=4096" }
config_paths = ["biome.json"]"#;

/// A typecheck check.
const TYPECHECK: &str = r#"

[checks.typecheck]
run = ["/workspace/node_modules/.bin/tsc", "--noEmit", "-p", "/workspace/tsconfig.json"]
failure_exit = 2
after_setup = true
wall_ms = 1200000
output_bytes = 8388608
environment = {}
config_paths = ["tsconfig.json", "packages/tsconfig/base.json"]"#;

fn operator(text: &str) -> ReplicaConfig {
    ReplicaConfig {
        bytes: text.as_bytes().to_vec(),
        origin: ImageOrigin::Operator,
    }
}

/// [`VALID`] with `checks` appended.
fn with(checks: &str) -> String {
    format!("{VALID}{checks}")
}

/// [`LINT`] with `from` replaced once; `from` must be there.
fn lint_with(from: &str, to: &str) -> String {
    assert!(LINT.contains(from), "the lint fixture has no {from:?}");
    with(&LINT.replacen(from, to, 1))
}

#[track_caller]
fn accepted(text: &str) -> Config {
    match load(&operator(text), &LoadPolicy::default()) {
        Ok(config) => config,
        Err(e) => panic!("expected the configuration to load, got {e:?}"),
    }
}

#[track_caller]
fn refused_at(text: &str, at: &str) -> String {
    match load(&operator(text), &LoadPolicy::default()) {
        Err(ReplicaError::Config { detail }) => {
            assert!(
                detail.starts_with(at),
                "expected a refusal at {at:?}, got {detail:?}"
            );
            detail
        }
        other => panic!("expected Config at {at:?}, got {other:?}"),
    }
}

fn declared(config: &Config) -> Vec<CodeCheck> {
    config.checks.declared().map(|(check, _)| check).collect()
}

/// No `[checks]` is no check; lint, typecheck or both are what they say.
#[test]
fn checks_absent_is_none() {
    let plain = accepted(VALID);
    assert_eq!(plain.checks, crate::config::Checks::default());
    assert!(declared(&plain).is_empty());
    assert_eq!(declared(&accepted(&with(LINT))), [CodeCheck::Lint]);
    assert_eq!(
        declared(&accepted(&with(TYPECHECK))),
        [CodeCheck::Typecheck]
    );
    // Lint first whatever order the file has.
    let both = accepted(&with(&format!("{TYPECHECK}{LINT}")));
    assert_eq!(declared(&both), [CodeCheck::Lint, CodeCheck::Typecheck]);
    let lint = both.checks.lint.as_ref().expect("lint");
    assert_eq!(lint.failure_exit, 1);
    assert!(!lint.after_setup);
    assert_eq!(lint.limits.wall_ms, 600_000);
    assert_eq!(lint.limits.output_bytes, 8_388_608);
    assert_eq!(lint.run.program, "/bin/sh");
    assert_eq!(
        lint.config_paths
            .iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>(),
        ["biome.json"]
    );
    assert_eq!(
        both.checks
            .get(CodeCheck::Typecheck)
            .map(|t| (t.failure_exit, t.after_setup)),
        Some((2, true))
    );
}

/// A `[checks]` that declares neither check is refused at `checks`, in
/// either spelling.
#[test]
fn checks_table_declares_a_check() {
    refused_at(&with("\n\n[checks]\n"), "checks: declares no check");
    // `checks = {}` as a key of the top level, before the first table.
    let inline = VALID.replacen(
        "name = \"fixture\"\n",
        "name = \"fixture\"\nchecks = {}\n",
        1,
    );
    refused_at(&inline, "checks: declares no check");
    refused_at(
        &VALID.replacen(
            "name = \"fixture\"\n",
            "name = \"fixture\"\nchecks = 1\n",
            1,
        ),
        "checks",
    );
}

/// Every key outside the seven is refused at its path, look-alikes of the
/// two table names included, and so is an array where a table is due.
#[test]
fn checks_unknown_keys_refused() {
    for name in [
        "Lint",
        "type_check",
        "\"lint \"",
        "\"lint\u{200b}\"",
        "\"lint\u{a0}\"",
    ] {
        let text = with(&LINT.replacen("[checks.lint]", &format!("[checks.{name}]"), 1));
        refused_at(&text, "checks");
    }
    refused_at(
        &with(&TYPECHECK.replacen("run = ", "Run = ", 1)),
        "checks.typecheck",
    );
    refused_at(
        &lint_with("failure_exit = 1", "failure_exit = 1\nexit = 1"),
        "checks.lint",
    );
    refused_at(
        &with(&LINT.replacen("[checks.lint]", "[[checks.lint]]", 1)),
        "checks.lint",
    );
    refused_at(
        &lint_with("config_paths", "single = []\nconfig_paths"),
        "checks.lint",
    );
}

/// Each of the seven keys is required.
#[test]
fn check_keys_required() {
    for (line, key) in [
        (
            "run = [\"/bin/sh\", \"-c\", \"cd /workspace && exec node node_modules/@biomejs/biome/bin/biome lint .\"]\n",
            "run",
        ),
        ("failure_exit = 1\n", "failure_exit"),
        ("after_setup = false\n", "after_setup"),
        ("wall_ms = 600000\n", "wall_ms"),
        ("output_bytes = 8388608\n", "output_bytes"),
        (
            "environment = { NODE_OPTIONS = \"--max-old-space-size=4096\" }\n",
            "environment",
        ),
    ] {
        let detail = refused_at(&lint_with(line, ""), &format!("checks.lint.{key}"));
        assert!(detail.contains("missing"), "{key}: {detail}");
    }
    let detail = refused_at(
        &lint_with("\nconfig_paths = [\"biome.json\"]", ""),
        "checks.lint.config_paths",
    );
    assert!(detail.contains("missing"), "{detail}");
}

/// `failure_exit` is an integer from 1 to 255: 0 is clean, and an exit
/// status has 8 bits.
#[test]
fn check_failure_exit_bounds() {
    for value in ["0", "256", "-1", "\"1\""] {
        refused_at(
            &lint_with("failure_exit = 1", &format!("failure_exit = {value}")),
            "checks.lint.failure_exit",
        );
    }
    for value in [1, 255] {
        let c = accepted(&lint_with(
            "failure_exit = 1",
            &format!("failure_exit = {value}"),
        ));
        assert_eq!(c.checks.lint.map(|l| l.failure_exit), Some(value));
    }
}

/// The limits have the bounds of every command, inclusive.
#[test]
fn check_limit_bounds() {
    for (key, bad, good) in [
        ("wall_ms", ["0", "14400001"], [1, 14_400_000]),
        ("output_bytes", ["0", "268435457"], [1, 268_435_456]),
    ] {
        let line = if key == "wall_ms" {
            "wall_ms = 600000"
        } else {
            "output_bytes = 8388608"
        };
        for value in bad {
            refused_at(
                &lint_with(line, &format!("{key} = {value}")),
                &format!("checks.lint.{key}"),
            );
        }
        for value in good {
            let c = accepted(&lint_with(line, &format!("{key} = {value}")));
            let limits = c.checks.lint.expect("lint").limits;
            let got = if key == "wall_ms" {
                limits.wall_ms
            } else {
                limits.output_bytes
            };
            assert_eq!(got, value, "{key}");
        }
    }
}

/// `run` follows the rules of every command and takes no placeholder: a
/// check gets no data, no report and no test.
#[test]
fn check_run_rules() {
    let run = "run = [\"/bin/sh\", \"-c\", \"cd /workspace && exec node node_modules/@biomejs/biome/bin/biome lint .\"]";
    let with_run = |argv: &str| lint_with(run, &format!("run = [{argv}]"));
    let quoted = |items: &[String]| {
        items
            .iter()
            .map(|a| format!("\"{a}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut refused: Vec<String> = vec![
        String::new(),
        String::from("\"bin/sh\""),
        String::from("\"{junit}\""),
        String::from("\"/bin/sh\", \"a\\u0000b\""),
        String::from("\"/bin/sh\", \"{\""),
        String::from("\"/bin/sh\", \"}\""),
    ];
    for placeholder in [
        "junit",
        "database_url",
        "test_file",
        "test_name_pattern",
        "seed_url",
        "database",
    ] {
        refused.push(format!("\"/bin/sh\", \"{{{placeholder}}}\""));
    }
    let mut many = vec![String::from("/bin/sh")];
    many.extend((1..65).map(|k| format!("a{k}")));
    refused.push(quoted(&many));
    refused.push(format!("\"/bin/sh\", \"{}\"", "a".repeat(4097)));
    for argv in &refused {
        refused_at(&with_run(argv), "checks.lint.run");
    }
    many.pop();
    let c = accepted(&with_run(&quoted(&many)));
    assert_eq!(c.checks.lint.expect("lint").run.args.len(), 63);
    let c = accepted(&with_run(&format!(
        "\"/bin/sh\", \"{}\", \"{{{{x}}}}\"",
        "a".repeat(4096)
    )));
    let args = c.checks.lint.expect("lint").run.args;
    assert_eq!(args[1].literal(), Some(String::from("{x}")));
}

/// `environment` follows the rules of every table of variables and takes
/// no placeholder.
#[test]
fn check_environment_rules() {
    let env = "environment = { NODE_OPTIONS = \"--max-old-space-size=4096\" }";
    let with_env = |table: &str| lint_with(env, &format!("environment = {{ {table} }}"));
    for table in [
        "\"1A\" = \"x\"",
        "https_proxy = \"x\"",
        "Https_Proxy = \"x\"",
        "YARN_HTTP_PROXY = \"x\"",
        "DATABASE_URL = \"{database_url}\"",
        "A = \"{junit}\"",
    ] {
        refused_at(&with_env(table), "checks.lint.environment");
    }
    let names = |n: usize| {
        (0..n)
            .map(|k| format!("V{k} = \"x\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    refused_at(&with_env(&names(65)), "checks.lint.environment");
    let c = accepted(&with_env(&names(64)));
    assert_eq!(c.checks.lint.expect("lint").environment.0.len(), 64);
}

/// `config_paths` is required, may be empty, and holds canonical relative
/// paths, each once; a look-alike is another path, taken as written.
#[test]
fn check_config_paths_rules() {
    let line = "config_paths = [\"biome.json\"]";
    let with_paths = |entries: &str| lint_with(line, &format!("config_paths = [{entries}]"));
    let c = accepted(&with_paths(""));
    assert!(c.checks.lint.expect("lint").config_paths.is_empty());
    for (entries, at) in [
        ("\"../a\"", "checks.lint.config_paths[0]"),
        ("\"/a\"", "checks.lint.config_paths[0]"),
        ("\"a//b\"", "checks.lint.config_paths[0]"),
        ("\"a/\"", "checks.lint.config_paths[0]"),
        ("\"./a\"", "checks.lint.config_paths[0]"),
        ("\"a/.\"", "checks.lint.config_paths[0]"),
        ("\"\"", "checks.lint.config_paths[0]"),
        ("\"a\\\\b\"", "checks.lint.config_paths[0]"),
        ("\"a\\u0000b\"", "checks.lint.config_paths[0]"),
        ("\"a\", \"a\"", "checks.lint.config_paths[1]"),
        ("1", "checks.lint.config_paths[0]"),
    ] {
        refused_at(&with_paths(entries), at);
    }
    refused_at(
        &lint_with(line, "config_paths = \"biome.json\""),
        "checks.lint.config_paths",
    );
    // A Cyrillic `о`: another file, protected as written and only itself.
    let c = accepted(&with_paths("\"biome.js\u{43e}n\""));
    let paths: Vec<String> = c
        .runner_paths()
        .iter()
        .map(|p| String::from(p.as_str()))
        .collect();
    assert!(
        paths.contains(&String::from("biome.js\u{43e}n")),
        "{paths:?}"
    );
    assert!(!paths.contains(&String::from("biome.json")), "{paths:?}");
}

fn agent(text: &str) -> ReplicaConfig {
    ReplicaConfig {
        bytes: text.as_bytes().to_vec(),
        origin: ImageOrigin::Agent,
    }
}

/// [`agent_valid`] with `checks` appended.
fn agent_with(checks: &str) -> String {
    format!("{}{checks}", agent_valid())
}

/// `text` as an agent's under [`valid_policy`] is `Config` at `at`.
#[track_caller]
fn agent_refused_at(text: &str, at: &str) -> String {
    match load(&agent(text), &valid_policy()) {
        Err(ReplicaError::Config { detail }) => {
            assert!(
                detail.starts_with(at),
                "expected a refusal at {at:?}, got {detail:?}"
            );
            detail
        }
        other => panic!("expected Config at {at:?}, got {other:?}"),
    }
}

/// An agent's configuration may declare code checks within the policy's
/// `max_command`; the probe decides which the adoption keeps (ADR-080,
/// D7).
#[test]
fn agent_checks_within_policy_load() {
    let policy = valid_policy();
    for (checks, want) in [
        (LINT, vec![CodeCheck::Lint]),
        (TYPECHECK, vec![CodeCheck::Typecheck]),
        (
            &format!("{LINT}{TYPECHECK}")[..],
            vec![CodeCheck::Lint, CodeCheck::Typecheck],
        ),
    ] {
        let loaded = load(&agent(&agent_with(checks)), &policy).expect("an agent's checks");
        assert_eq!(declared(&loaded), want);
    }
}

/// The bound is inclusive: a check's `wall_ms` and `output_bytes` at the
/// policy's `max_command` load, one more is `Config` at the check's key,
/// for both checks (ADR-080, D7).
#[test]
fn agent_check_wall_ms_at_max_command_loads() {
    let max = valid_max_command();
    for (text, key, at) in [
        (LINT, "wall_ms = 600000", max.wall_ms),
        (LINT, "output_bytes = 8388608", max.output_bytes),
        (TYPECHECK, "wall_ms = 1200000", max.wall_ms),
        (TYPECHECK, "output_bytes = 8388608", max.output_bytes),
    ] {
        let name = key.split(' ').next().unwrap_or(key);
        let at_max = text.replacen(key, &format!("{name} = {at}"), 1);
        assert_ne!(at_max, text, "{key}");
        let loaded = load(&agent(&agent_with(&at_max)), &valid_policy());
        assert!(loaded.is_ok(), "{key} at {at}: {loaded:?}");
    }
}

#[test]
fn agent_check_wall_ms_one_over_is_refused() {
    let max = valid_max_command();
    for (text, key, over, check) in [
        (LINT, "wall_ms = 600000", max.wall_ms + 1, "lint"),
        (LINT, "output_bytes = 8388608", max.output_bytes + 1, "lint"),
        (TYPECHECK, "wall_ms = 1200000", max.wall_ms + 1, "typecheck"),
        (
            TYPECHECK,
            "output_bytes = 8388608",
            max.output_bytes + 1,
            "typecheck",
        ),
    ] {
        let name = key.split(' ').next().unwrap_or(key);
        let over_text = text.replacen(key, &format!("{name} = {over}"), 1);
        let detail = agent_refused_at(&agent_with(&over_text), &format!("checks.{check}.{name}"));
        assert!(detail.contains("agent"), "{detail}");
        // The operator's configuration is not held to the policy.
        assert!(load(&operator(&with(&over_text)), &valid_policy()).is_ok());
    }
}

/// Every other check rule applies to an agent's configuration as to the
/// operator's: an agent's check is refused where the operator's is
/// (ADR-080, D7).
#[test]
fn operator_checks_unchanged() {
    let policy = valid_policy();
    for (from, to, at) in [
        (
            "failure_exit = 1",
            "failure_exit = 0",
            "checks.lint.failure_exit",
        ),
        (
            "config_paths = [\"biome.json\"]",
            "config_paths = [\"/biome.json\"]",
            "checks.lint.config_paths",
        ),
    ] {
        let bad = LINT.replacen(from, to, 1);
        refused_at(&with(&bad), at);
        agent_refused_at(&agent_with(&bad), at);
    }
    assert!(load(&operator(&with(LINT)), &policy).is_ok());
}

/// An agent's configuration adopted with only the lint kept renders
/// without `[checks.typecheck]`, loads again as an agent's, and adopting
/// it again gives the same bytes; with none kept it has no `[checks]`
/// table at all (ADR-080, D6).
#[test]
fn adopt_round_trips_with_kept_checks() {
    let policy = valid_policy();
    let input = agent(&agent_with(&format!("{LINT}{TYPECHECK}")));
    let loaded = load(&input, &policy).expect("loads");
    let minimums = loaded
        .tests
        .suites
        .iter()
        .map(|s| (s.name.clone(), s.min_passed))
        .collect::<Vec<_>>();
    let adoption = |checks: Vec<CodeCheck>| Adoption {
        minimums: minimums.clone(),
        egress: loaded.prepare.egress.clone(),
        checks,
    };
    let once = adopt(&input, &adoption(vec![CodeCheck::Lint]), &policy).expect("adopted");
    assert_eq!(once.origin, ImageOrigin::Agent);
    let reloaded = load(&once, &policy).expect("the adopted form loads as an agent's");
    assert_eq!(declared(&reloaded), vec![CodeCheck::Lint]);
    assert_eq!(reloaded.checks.lint, loaded.checks.lint);
    let twice = adopt(&once, &adoption(vec![CodeCheck::Lint]), &policy).expect("again");
    assert_eq!(twice.bytes, once.bytes);
}

#[test]
fn adopt_with_no_kept_check_renders_none() {
    let policy = valid_policy();
    let input = agent(&agent_with(&format!("{LINT}{TYPECHECK}")));
    let loaded = load(&input, &policy).expect("loads");
    let adoption = Adoption {
        minimums: loaded
            .tests
            .suites
            .iter()
            .map(|s| (s.name.clone(), s.min_passed))
            .collect(),
        egress: loaded.prepare.egress.clone(),
        checks: Vec::new(),
    };
    let got = adopt(&input, &adoption, &policy).expect("adopted");
    let text = String::from_utf8(got.bytes.clone()).expect("UTF-8");
    assert!(!text.contains("[checks"), "{text}");
    let reloaded = load(&got, &policy).expect("loads");
    assert_eq!(declared(&reloaded), Vec::<CodeCheck>::new());
}

fn runner_paths_of(text: &str) -> Vec<String> {
    accepted(text)
        .runner_paths()
        .iter()
        .map(|p| String::from(p.as_str()))
        .collect()
}

/// The runner paths are the tests' (listed, then what suite commands
/// name), then lint's configuration paths and command paths, then
/// typecheck's, each path once at its first place; `/workspace` alone and
/// an option holding a path are not taken (ADR-065 D2, ADR-075 D1).
#[test]
fn runner_paths_include_check_paths() {
    assert_eq!(
        runner_paths_of(VALID),
        ["vitest.config.ts", "node_modules/.bin/vitest"]
    );
    let lint = LINT
        .replacen(
            "run = [\"/bin/sh\", \"-c\", \"cd /workspace && exec node node_modules/@biomejs/biome/bin/biome lint .\"]",
            "run = [\"/usr/local/bin/node\", \"/workspace/node_modules/@biomejs/biome/bin/biome\", \"/workspace\", \"--config-path=/workspace/x.json\", \"/workspace/vitest.config.ts\", \"lint\"]",
            1,
        )
        .replacen(
            "config_paths = [\"biome.json\"]",
            "config_paths = [\"biome.json\", \"tsconfig.json\"]",
            1,
        );
    let typecheck = TYPECHECK.replacen(
        "config_paths = [\"tsconfig.json\", \"packages/tsconfig/base.json\"]",
        "config_paths = [\"tsconfig.json\", \"packages/tsconfig/base.json\", \"biome.json\"]",
        1,
    );
    assert_eq!(
        runner_paths_of(&with(&format!("{typecheck}{lint}"))),
        [
            "vitest.config.ts",
            "node_modules/.bin/vitest",
            "biome.json",
            "tsconfig.json",
            "node_modules/@biomejs/biome/bin/biome",
            "packages/tsconfig/base.json",
            "node_modules/.bin/tsc",
        ]
    );
    // A check alone adds its own paths only.
    assert_eq!(
        runner_paths_of(&with(TYPECHECK)),
        [
            "vitest.config.ts",
            "node_modules/.bin/vitest",
            "tsconfig.json",
            "packages/tsconfig/base.json",
            "node_modules/.bin/tsc",
        ]
    );
}

/// The canonical form keeps both checks, or one, with control characters
/// and braces in arguments and values, and loads back to the same
/// configuration (ADR-058 D2's round trip).
#[test]
fn render_round_trips_checks() {
    let tricky = LINT
        .replacen("\"-c\"", "\"-c\\u0001\\t{{x}}\"", 1)
        .replacen("--max-old-space-size=4096", "a\\u007f\\\"b\\\\c {{y}}", 1);
    for text in [
        with(&format!("{LINT}{TYPECHECK}")),
        with(TYPECHECK),
        with(&tricky),
    ] {
        let config = accepted(&text);
        let canonical = crate::render::render(&config);
        assert!(canonical.contains("[checks."), "{canonical}");
        let again = accepted(&canonical);
        assert_eq!(again, config);
        assert_eq!(crate::render::render(&again), canonical);
    }
    let both = crate::render::render(&accepted(&with(&format!("{TYPECHECK}{LINT}"))));
    let lint = both.find("[checks.lint]").expect("lint");
    let typecheck = both.find("[checks.typecheck]").expect("typecheck");
    assert!(lint < typecheck, "{both}");
    let tail = &both[typecheck..];
    let keys: Vec<&str> = tail
        .lines()
        .skip(1)
        .filter_map(|l| l.split(" = ").next())
        .filter(|k| !k.is_empty())
        .collect();
    assert_eq!(
        keys,
        [
            "run",
            "failure_exit",
            "after_setup",
            "wall_ms",
            "output_bytes",
            "environment",
            "config_paths"
        ]
    );
}

/// `after_setup` is a boolean: the operator says whether the check needs
/// what setup writes; a string, a number or an array is refused, never
/// read as one of the two (ADR-075, D3).
#[test]
fn check_after_setup_is_a_boolean() {
    let late = accepted(&lint_with("after_setup = false", "after_setup = true"));
    assert!(late.checks.lint.as_ref().is_some_and(|l| l.after_setup));
    for value in ["\"false\"", "0", "1", "[false]", "{}"] {
        let detail = refused_at(
            &lint_with("after_setup = false", &format!("after_setup = {value}")),
            "checks.lint.after_setup",
        );
        assert!(detail.contains("true or false"), "{value}: {detail}");
    }
}

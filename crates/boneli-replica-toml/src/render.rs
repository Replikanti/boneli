//! The canonical writer of the format and the adoption it serves (#14,
//! ADR-072 D5).
//!
//! [`render`] writes a loaded [`Config`] back as TOML that [`load`] reads
//! to the same `Config`: one key per line in the order of ADR-058 D2, the
//! tables and arrays of tables in that order too, basic strings with `"`,
//! `\` and every control character (`char::is_control`: U+0000 to U+001F
//! and U+007F to U+009F) escaped, the rest of Unicode as it is, every
//! template with `{{` and `}}` for its literal braces, and no comments. An
//! environment and an artifact's per-architecture source are inline tables
//! on their key's line, as the shipped files write them. `[checks.lint]`
//! and `[checks.typecheck]` come last, in that order (ADR-075, D1), after
//! `[agent]` (ADR-098, D4), which is written only when its environment
//! has a variable. An
//! optional key or table the configuration does not have is left out; a
//! service's `environment` is always written, `{}` when it is empty,
//! which loads to the same value. A declared server is an inline table
//! after `container`, its `auth` written only when it is not `trust`
//! (ADR-097).
//!
//! [`adopt`] is the one caller: it replaces every suite's `min_passed` and
//! the prepare egress, renders the result, loads it again and requires it
//! to equal the replaced configuration, so nothing but the two fields can
//! change whatever the writer does.

use std::fmt::Write as _;

use boneli_app::{
    Adoption, CodeCheck, FaultOrigin, MAX_ADOPTED_CONFIG_BYTES, ReplicaConfig, ReplicaError,
    SuiteInfo, adopted_values, cap_detail,
};

use crate::config::{
    Arch, Argv, Artifact, Config, Environment, LoadPolicy, MAX_CONFIG_BYTES, PostgresServer,
    ServerAuth, ServiceRun, Source, Step, load, same_repository,
};
use crate::template::{Piece, Template};

/// `text` as a TOML basic string: `"` and `\` escaped, every control
/// character as `\uXXXX`, the rest as it is.
fn string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A declared server as an inline table (ADR-097, D1): `bin`, then
/// `max_wal_size` and `auth` when the configuration has them; `trust`, the
/// default, is left out.
fn postgres_server(server: &PostgresServer) -> String {
    let mut parts = vec![format!("bin = {}", string(&server.bin))];
    if let Some(size) = &server.max_wal_size {
        parts.push(format!("max_wal_size = {}", string(size)));
    }
    if server.auth == ServerAuth::ScramSha256 {
        parts.push(format!("auth = {}", string("scram-sha-256")));
    }
    format!("{{ {} }}", parts.join(", "))
}

/// Literal text of a template, with its braces doubled.
fn braces(text: &str) -> String {
    text.replace('{', "{{").replace('}', "}}")
}

/// A template as the string the loader parses it from.
fn template_text(template: &Template) -> String {
    let mut out = String::new();
    for piece in template.pieces() {
        match piece {
            Piece::Text(t) => out.push_str(&braces(t)),
            Piece::Slot(s) => {
                let _ = write!(out, "{s}");
            }
        }
    }
    out
}

fn template(t: &Template) -> String {
    string(&template_text(t))
}

fn strings<'a>(items: impl IntoIterator<Item = &'a str>) -> String {
    let parts: Vec<String> = items.into_iter().map(string).collect();
    format!("[{}]", parts.join(", "))
}

fn templates<'a>(items: impl IntoIterator<Item = &'a Template>) -> String {
    let parts: Vec<String> = items.into_iter().map(template).collect();
    format!("[{}]", parts.join(", "))
}

/// A program and its arguments: the program is a literal the loader reads
/// as a template, so its braces are doubled too.
fn argv(a: &Argv) -> String {
    let mut parts = vec![string(&braces(&a.program))];
    parts.extend(a.args.iter().map(template));
    format!("[{}]", parts.join(", "))
}

/// An environment as an inline table, in its order. Variable names are
/// `[A-Za-z_][A-Za-z0-9_]*` (the loader's rule), so they are bare keys.
fn environment(e: &Environment) -> String {
    if e.0.is_empty() {
        return String::from("{}");
    }
    let parts: Vec<String> =
        e.0.iter()
            .map(|(name, value)| format!("{name} = {}", template(value)))
            .collect();
    format!("{{ {} }}", parts.join(", "))
}

fn source(s: &Source) -> String {
    let hex: String = s.sha256.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{{ url = {}, sha256 = {}, bytes = {} }}",
        string(&s.url.to_string()),
        string(&hex),
        s.bytes
    )
}

fn line(out: &mut String, key: &str, value: impl std::fmt::Display) {
    let _ = writeln!(out, "{key} = {value}");
}

fn step(out: &mut String, header: &str, s: &Step) {
    let _ = writeln!(out, "\n[[{header}]]");
    line(out, "container", string(s.container.as_str()));
    line(out, "run", argv(&s.run));
    line(out, "wall_ms", s.limits.wall_ms);
    line(out, "output_bytes", s.limits.output_bytes);
    line(out, "environment", environment(&s.environment));
}

fn artifact(out: &mut String, a: &Artifact) {
    out.push_str("\n[[prepare.artifact]]\n");
    line(out, "name", string(&a.name));
    line(out, "destination", string(&a.destination));
    for arch in Arch::ALL {
        if let Some(s) = a.source_on(arch) {
            line(out, arch.key(), source(s));
        }
    }
    if !a.redirect_hosts.is_empty() {
        line(
            out,
            "redirect_hosts",
            strings(a.redirect_hosts.iter().map(String::as_str)),
        );
    }
}

/// The configuration in canonical form (module documentation).
pub fn render(c: &Config) -> String {
    let mut out = String::new();
    line(&mut out, "format", 1);
    line(&mut out, "name", string(&c.name));
    if let Some(r) = &c.repository {
        out.push_str("\n[repository]\n");
        line(&mut out, "url", string(&r.url));
        line(&mut out, "commit", string(&r.commit));
    }
    for container in &c.containers {
        out.push_str("\n[[container]]\n");
        line(&mut out, "name", string(container.name.as_str()));
        line(&mut out, "image", string(&container.image));
        line(&mut out, "digest", string(&container.digest));
    }
    for (pod, limits) in [("prepare", &c.prepare_limits), ("run", &c.run_limits)] {
        let _ = writeln!(out, "\n[limits.{pod}]");
        line(&mut out, "memory_bytes", limits.memory_bytes);
        line(&mut out, "processes", limits.processes);
        line(&mut out, "cpu_millis", limits.cpu_millis);
        line(&mut out, "workspace_bytes", limits.workspace_bytes);
        line(&mut out, "workspace_inodes", limits.workspace_inodes);
        line(&mut out, "tmp_bytes", limits.tmp_bytes);
        line(&mut out, "shm_bytes", limits.shm_bytes);
    }
    for s in &c.services {
        out.push_str("\n[[service]]\n");
        line(&mut out, "name", string(&s.name));
        line(&mut out, "container", string(s.container.as_str()));
        match &s.run {
            ServiceRun::Command {
                start,
                health,
                environment: vars,
            } => {
                line(&mut out, "start", argv(start));
                line(&mut out, "health", argv(health));
                line(&mut out, "health_ms", s.health_ms);
                line(&mut out, "environment", environment(vars));
            }
            ServiceRun::Postgresql(server) => {
                line(&mut out, "postgresql", postgres_server(server));
                line(&mut out, "health_ms", s.health_ms);
            }
        }
    }
    out.push_str("\n[prepare]\n");
    line(
        &mut out,
        "egress",
        strings(c.prepare.egress.iter().map(String::as_str)),
    );
    line(&mut out, "egress_port", c.prepare.egress_port);
    for a in &c.prepare.artifacts {
        artifact(&mut out, a);
    }
    for s in &c.prepare.steps {
        step(&mut out, "prepare.step", s);
    }
    out.push_str("\n[prepare.seal]\n");
    line(
        &mut out,
        "paths",
        strings(c.prepare.seal.paths.iter().map(|p| p.as_str())),
    );
    if let Some(d) = &c.prepare.seal.discover {
        line(&mut out, "discover", string(d));
    }
    for s in &c.setup {
        step(&mut out, "setup.step", s);
    }
    if let Some(d) = &c.data {
        out.push_str("\n[data]\n");
        line(&mut out, "container", string(d.container.as_str()));
        line(&mut out, "environment", environment(&d.environment));
        line(
            &mut out,
            "maintenance_database",
            string(&d.maintenance_database),
        );
        line(&mut out, "seed_database", string(&d.seed_database));
        line(&mut out, "url", template(&d.url));
        line(&mut out, "max_live_copies", d.max_live_copies);
        for s in &d.steps {
            step(&mut out, "data.step", s);
        }
    }
    let t = &c.tests;
    out.push_str("\n[tests]\n");
    line(&mut out, "junit", string(&t.junit));
    line(&mut out, "report_bytes", t.report_bytes);
    line(&mut out, "failure_exit", t.failure_exit);
    line(
        &mut out,
        "runner_paths",
        strings(t.listed_runner_paths.iter().map(|p| p.as_str())),
    );
    for s in &t.suites {
        out.push_str("\n[[tests.suite]]\n");
        line(&mut out, "name", string(&s.name));
        line(
            &mut out,
            "suffixes",
            strings(s.suffixes.iter().map(String::as_str)),
        );
        line(&mut out, "baseline", argv(&s.baseline));
        for arch in Arch::ALL {
            let args = &s.exclude[arch.index()];
            if !args.is_empty() {
                line(&mut out, arch.exclude_key(), templates(args));
            }
        }
        for arch in Arch::ALL {
            let files = &s.excluded_files[arch.index()];
            if !files.is_empty() {
                line(
                    &mut out,
                    arch.excluded_files_key(),
                    strings(files.iter().map(|p| p.as_str())),
                );
            }
        }
        if !s.baseline_files.is_empty() {
            line(
                &mut out,
                "baseline_files",
                strings(s.baseline_files.iter().map(|p| p.as_str())),
            );
        }
        line(&mut out, "single", argv(&s.single));
        line(&mut out, "environment", environment(&s.environment));
        line(&mut out, "wall_ms", s.limits.wall_ms);
        line(&mut out, "output_bytes", s.limits.output_bytes);
        line(&mut out, "min_passed", s.min_passed);
    }
    if !c.agent.environment.0.is_empty() {
        out.push_str("\n[agent]\n");
        line(&mut out, "environment", environment(&c.agent.environment));
    }
    for (check, spec) in c.checks.declared() {
        let _ = writeln!(out, "\n[checks.{check}]");
        line(&mut out, "run", argv(&spec.run));
        line(&mut out, "failure_exit", spec.failure_exit);
        line(&mut out, "after_setup", spec.after_setup);
        line(&mut out, "wall_ms", spec.limits.wall_ms);
        line(&mut out, "output_bytes", spec.limits.output_bytes);
        line(&mut out, "environment", environment(&spec.environment));
        line(
            &mut out,
            "config_paths",
            strings(spec.config_paths.iter().map(|p| p.as_str())),
        );
    }
    out
}

/// The suites of a loaded configuration as the port gives them.
pub fn suite_infos(c: &Config) -> Vec<SuiteInfo> {
    c.tests
        .suites
        .iter()
        .map(|s| SuiteInfo {
            name: s.name.clone(),
            suffixes: s.suffixes.clone(),
            min_passed: s.min_passed,
            baseline_files: s.baseline_files.clone(),
        })
        .collect()
}

/// A change the tests make to the canonical form before `adopt` reloads
/// it.
#[cfg(test)]
pub(crate) type WriterFault = fn(String) -> String;

#[cfg(test)]
thread_local! {
    /// A fault the tests put between the writer and the reload in
    /// [`adopt`], so the reload guard's `Failed` branch is exercised: a
    /// writer that changed another field or wrote no TOML.
    pub(crate) static WRITER_FAULT: std::cell::Cell<Option<WriterFault>> =
        const { std::cell::Cell::new(None) };
}

/// `Replica::adopt` of the format (ADR-072, D5; ADR-080, D6): loads
/// `config` under `policy`, checks the adoption with [`adopted_values`],
/// replaces every suite's `min_passed` and the prepare egress, drops every
/// `[checks.*]` table the adoption does not keep, writes the repository of
/// [`LoadPolicy::for_repository`] as `[repository]` (a configuration that
/// names another is `Config`), and renders the result, which keeps the
/// input's origin. A result over
/// [`MAX_ADOPTED_CONFIG_BYTES`] is `Config`. The result is loaded again
/// under the same policy and must equal the replaced configuration; if it
/// does not load or differs, the writer is at fault and the adoption is
/// `Failed`.
pub fn adopt(
    config: &ReplicaConfig,
    adoption: &Adoption,
    policy: &LoadPolicy,
) -> Result<ReplicaConfig, ReplicaError> {
    let mut replaced = load(config, policy)?;
    // The build's repository (ADR-112, D4): an `Agent` configuration that
    // names another was refused by `load`, an `Operator` one is here, and
    // the configuration the adoption gives names the build's.
    same_repository(&replaced, policy)?;
    if let Some(built) = policy.repository() {
        replaced.repository = Some(built.clone());
    }
    let declared: Vec<CodeCheck> = replaced.checks.declared().map(|(c, _)| c).collect();
    let adopted = adopted_values(
        &suite_infos(&replaced),
        &replaced.prepare.egress,
        &declared,
        adoption,
    )?;
    for (suite, minimum) in replaced.tests.suites.iter_mut().zip(adopted.minimums) {
        suite.min_passed = minimum;
    }
    replaced.prepare.egress = adopted.egress;
    if !adopted.checks.contains(&CodeCheck::Lint) {
        replaced.checks.lint = None;
    }
    if !adopted.checks.contains(&CodeCheck::Typecheck) {
        replaced.checks.typecheck = None;
    }
    let text = render(&replaced);
    #[cfg(test)]
    let text = match WRITER_FAULT.with(std::cell::Cell::get) {
        Some(fault) => fault(text),
        None => text,
    };
    if text.len() > MAX_ADOPTED_CONFIG_BYTES.min(MAX_CONFIG_BYTES) {
        return Err(ReplicaError::Config {
            detail: format!(
                "the adopted configuration is {} bytes in canonical form, more than \
                 {MAX_ADOPTED_CONFIG_BYTES}",
                text.len()
            ),
        });
    }
    let adopted = ReplicaConfig {
        bytes: text.into_bytes(),
        origin: config.origin,
    };
    match load(&adopted, policy) {
        Ok(again) if again == replaced => Ok(adopted),
        Ok(_) => Err(ReplicaError::Failed {
            detail: String::from(
                "the canonical form of the adopted configuration loads to another \
                 configuration than the one adopted",
            ),
            origin: FaultOrigin::Host,
            timed_out: false,
        }),
        Err(e) => Err(ReplicaError::Failed {
            detail: cap_detail(format!(
                "the canonical form of the adopted configuration does not load: {e}"
            )),
            origin: FaultOrigin::Host,
            timed_out: false,
        }),
    }
}

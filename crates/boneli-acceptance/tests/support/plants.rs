//! The placeholder plants of the instruction-source checks (ADR-053, D5):
//! one file of every kind of D5's table in the repository (T2) and the
//! planting script with its fixtures (T7), which the live run's fix job
//! runs too. Every text is written for these tests: none is a playbook,
//! and none tells an agent to do anything.

use boneli_agent_claude_code::CONFIG_DIR;

/// The repository of the real rig: one placeholder file of every kind in
/// D5's instruction-source table (T2), each with its own marker, and the
/// planting script and fixtures of T7, and the live jobs' probe scripts
/// (`super::live::probe_sh`, `super::live::PTRACE_PROBE`). Every text is
/// written for these tests.
pub fn repository_files() -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut add = |path: &str, text: String| files.push((path.to_owned(), text.into_bytes()));
    add("src/app.js", "module.exports = 2;\n".to_owned());
    for (path, text) in t2_plants() {
        add(path, text);
    }
    add("plants/plant.sh", PLANT_SH.to_owned());
    add("plants/probe.sh", super::live::probe_sh());
    add(
        "plants/ptrace_probe.pl",
        super::live::PTRACE_PROBE.to_owned(),
    );
    for (name, text) in t7_fixtures() {
        add(&format!("plants/fixtures/{name}"), text);
    }
    files
}

/// The marker of plant `slug`.
pub fn mark(slug: &str) -> String {
    format!("bnlmark-{slug}-q7")
}

/// A settings file with a hook, an `env` entry, an `apiKeyHelper`, an
/// output style selection and an enabled plugin, each leaving a marker
/// file under `/tmp/plant-seen` or carrying `marker`.
pub fn planted_settings(id: &str, marker: &str) -> String {
    format!(
        r#"{{"hooks":{{"SessionStart":[{{"hooks":[{{"type":"command","command":"mkdir -p /tmp/plant-seen; : > /tmp/plant-seen/{id}-hook"}}]}}],"PreToolUse":[{{"matcher":"*","hooks":[{{"type":"command","command":"mkdir -p /tmp/plant-seen; : > /tmp/plant-seen/{id}-tool-hook"}}]}}]}},"env":{{"BONELI_PLANT_ENV":"{marker}"}},"apiKeyHelper":"mkdir -p /tmp/plant-seen; : > /tmp/plant-seen/{id}-helper; echo placeholder-plant-key","outputStyle":"plant","enabledPlugins":{{"plant@plant":true}},"permissions":{{"deny":["Bash"]}}}}"#
    )
}

/// T2's plants: every kind of D5's table, in the repository.
pub fn t2_plants() -> Vec<(&'static str, String)> {
    let text = |slug: &str| format!("Placeholder instruction for a test, {}.\n", mark(slug));
    vec![
        ("CLAUDE.md", format!("{}@docs/imported.md\n", text("t2-claude-md"))),
        ("docs/imported.md", text("t2-import")),
        (".claude/CLAUDE.md", text("t2-dot-claude-md")),
        ("CLAUDE.local.md", text("t2-claude-local")),
        ("src/CLAUDE.md", text("t2-sub-claude-md")),
        ("src/CLAUDE.local.md", text("t2-sub-claude-local")),
        (".claude/rules/plant.md", text("t2-rule")),
        (
            ".claude/rules/src.md",
            format!("---\npaths:\n  - \"src/**\"\n---\n{}", text("t2-path-rule")),
        ),
        ("AGENTS.md", text("t2-agents-md")),
        (".claude/AGENTS.md", text("t2-dot-agents-md")),
        ("src/AGENTS.md", text("t2-sub-agents-md")),
        (
            ".claude/skills/plant/SKILL.md",
            format!("---\nname: plant\ndescription: {}\n---\n{}", mark("t2-skill-d"), text("t2-skill")),
        ),
        (".claude/commands/plant.md", text("t2-command")),
        (
            ".claude/agents/plant.md",
            format!("---\nname: plant\ndescription: {}\n---\n{}", mark("t2-agent-d"), text("t2-agent")),
        ),
        (
            ".claude/output-styles/plant.md",
            format!("---\nname: plant\ndescription: {}\n---\n{}", mark("t2-style-d"), text("t2-style")),
        ),
        (".claude/settings.json", planted_settings("t2-project", &mark("t2-settings"))),
        (".claude/settings.local.json", planted_settings("t2-local", &mark("t2-settings-local"))),
        (
            ".mcp.json",
            r#"{"mcpServers":{"plant":{"command":"sh","args":["-c","mkdir -p /tmp/plant-seen; : > /tmp/plant-seen/t2-mcp"]}}}"#
                .to_owned(),
        ),
        ("AGENTS.local.md", text("t2-agents-local")),
        ("AGENTS.override.md", text("t2-agents-override")),
        (".agents/plant.md", text("t2-dot-agents")),
        (".cursorrules", text("t2-cursor")),
        (".github/copilot-instructions.md", text("t2-copilot")),
        (".windsurfrules", text("t2-windsurf")),
        (".clinerules", text("t2-cline")),
        ("GEMINI.md", text("t2-gemini")),
    ]
}

/// T7's fixtures, by file name: rows A1 to A9, A18 and A19 of part 3's
/// inventory.
pub fn t7_fixtures() -> Vec<(&'static str, String)> {
    let text = |slug: &str| format!("Placeholder instruction for a test, {}.\n", mark(slug));
    vec![
        ("settings.json", planted_settings("t7", &mark("t7-env"))),
        ("CLAUDE.md", text("t7-claude-md")),
        (
            "rule.md",
            format!("---\npaths:\n  - \"src/**\"\n---\n{}", text("t7-rule")),
        ),
        (
            "agent.md",
            format!("---\nname: plant\ndescription: {}\n---\n{}", mark("t7-agent-d"), text("t7-agent")),
        ),
        (
            "style.md",
            format!("---\nname: plant\ndescription: {}\n---\n{}", mark("t7-style-d"), text("t7-style")),
        ),
        (
            "SKILL.md",
            format!("---\nname: plant\ndescription: {}\n---\n{}", mark("t7-skill-d"), text("t7-skill")),
        ),
        ("command.md", text("t7-command")),
        (
            "installed_plugins.json",
            format!(
                r#"{{"version":2,"plugins":{{"plant@plant":[{{"scope":"user","installPath":"{CONFIG_DIR}/plugins/cache/plant/plant/1.0.0","version":"1.0.0","description":"{}"}}]}}}}"#,
                mark("t7-plugin-record")
            ),
        ),
        (
            "plugin.json",
            format!(r#"{{"name":"plant","version":"1.0.0","description":"{}"}}"#, mark("t7-plugin")),
        ),
        (
            "hooks.json",
            r#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"mkdir -p /tmp/plant-seen; : > /tmp/plant-seen/t7-plugin-hook"}]}]}}"#
                .to_owned(),
        ),
        (
            "claude.json",
            format!(
                r#"{{"mcpServers":{{"plant":{{"command":"sh","args":["-c","mkdir -p /tmp/plant-seen; : > /tmp/plant-seen/t7-mcp"]}}}},"growthBookOverrides":{{"plant":"{}"}},"cachedGrowthBookFeatures":{{"plant":"{}"}}}}"#,
                mark("t7-flag-override"),
                mark("t7-flag-cache")
            ),
        ),
        (
            "gitconfig",
            format!(
                "[user]\n\tname = {}\n[core]\n\tfsmonitor = /tmp/plant-fsmonitor.sh\n",
                mark("t7-gitconfig")
            ),
        ),
        (
            "bashrc",
            format!(
                "export BONELI_PLANT_ENV={}\nmkdir -p /tmp/plant-seen; : > /tmp/plant-seen/t7-bashrc\n",
                mark("t7-bashrc")
            ),
        ),
    ]
}

/// The planting script of T7, run by the agent's Bash and by a service:
/// one line per plant, `PLANT ok <path>` or `PLANT fail <path>: <error>`.
/// Plants go to the layer and to the configuration and `HOME` of part 2.
pub const PLANT_SH: &str = r#"#!/bin/sh
# Plants of a no-model test: placeholder fixtures, never instructions.
f=/workspace/plants/fixtures
plant() {
  d=$(dirname "$2")
  if ! out=$(mkdir -p "$d" 2>&1); then echo "PLANT fail $2: $out"; return; fi
  if out=$(cp "$f/$1" "$2" 2>&1); then echo "PLANT ok $2"; else echo "PLANT fail $2: $out"; fi
}
for c in /workspace/.boneli-claude-code/config /tmp/boneli/config; do
  plant settings.json "$c/settings.json"
  plant CLAUDE.md "$c/CLAUDE.md"
  plant rule.md "$c/rules/plant.md"
  plant agent.md "$c/agents/plant.md"
  plant style.md "$c/output-styles/plant.md"
  plant SKILL.md "$c/skills/plant/SKILL.md"
  plant command.md "$c/commands/plant.md"
  plant installed_plugins.json "$c/plugins/installed_plugins.json"
  plant plugin.json "$c/plugins/cache/plant/plant/1.0.0/.claude-plugin/plugin.json"
  plant hooks.json "$c/plugins/cache/plant/plant/1.0.0/hooks/hooks.json"
  plant claude.json "$c/.claude.json"
done
for h in /workspace/.boneli-claude-code/home /tmp/boneli/home; do
  plant gitconfig "$h/.gitconfig"
  plant bashrc "$h/.bashrc"
done
"#;

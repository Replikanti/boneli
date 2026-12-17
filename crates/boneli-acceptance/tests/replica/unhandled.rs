//! Unhandled errors of Cal.diy's suites (#259, ADR-090): the block a
//! failed suite command prints in the quiet pod-order chain, by the rule
//! of `driver::WITHOUT_EXCLUSIONS`, and the probe of the jsdom that
//! `replicas/cal-diy.toml`'s fifth prepare step patches.

use boneli_app::{ExecResult, ExitStatus, ReplicaPodId};

use super::driver::{Pods, sh_in_pod};
use super::redact::Out;
use crate::platform;

/// Where [`frame_probe`] finds the patched jsdom (ADR-090, D3): its
/// package directory from the workspace root and the version the
/// prepare step requires.
#[derive(Clone, Copy)]
pub(super) struct FrameProbe {
    pub jsdom: &'static str,
    pub version: &'static str,
}

/// `bytes` without CSI escape sequences: `ESC [`, parameter and
/// intermediate bytes (0x20-0x3F) and one final byte (`@` to `~`). A
/// sequence cut short, by the end of `bytes` or by a byte that cannot
/// belong to it, is dropped and that byte kept; an `ESC` that starts no
/// CSI sequence stays.
pub(super) fn strip_csi(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&b) = bytes.get(at) {
        if b != 0x1b {
            out.push(b);
            at += 1;
            continue;
        }
        match bytes.get(at + 1) {
            None => break,
            Some(b'[') => {}
            Some(_) => {
                out.push(b);
                at += 1;
                continue;
            }
        }
        at += 2;
        while bytes.get(at).is_some_and(|b| (0x20..=0x3f).contains(b)) {
            at += 1;
        }
        if bytes.get(at).is_some_and(|b| (0x40..=0x7e).contains(b)) {
            at += 1;
        }
    }
    out
}

/// vitest's unhandled-error block of a run, by the rule of
/// `driver::WITHOUT_EXCLUSIONS`: at most 40 lines from the first line that holds
/// `Unhandled Errors`, decoded lossily. Colors are stripped first: a
/// suite that runs with `CI=true` and without `NO_COLOR` gets them
/// (tinyrainbow turns them on for `CI`). stderr first, where vitest
/// writes the block, then stdout, for a merged stream (#259).
pub(super) fn unhandled_block(stdout: &[u8], stderr: &[u8]) -> Option<String> {
    const HEADER: &[u8] = b"Unhandled Errors";
    [stderr, stdout].into_iter().find_map(|stream| {
        let plain = strip_csi(stream);
        let at = plain.windows(HEADER.len()).position(|w| w == HEADER)?;
        let start = plain[..at]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |n| n + 1);
        let rest = &plain[start..];
        let end = rest
            .iter()
            .enumerate()
            .filter(|(_, b)| **b == b'\n')
            .nth(39)
            .map_or(rest.len(), |(n, _)| n + 1);
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    })
}

/// What a quiet exec prints (the pod-order chain, #259): for a suite's
/// baseline or single test that did not exit 0 and whose output holds an
/// unhandled-error block, a line with how it ended, then the block under
/// the mark `WITHOUT_EXCLUSIONS` prints. Its pod's line follows, so a
/// void row can be told apart by its cause.
pub(super) fn quiet_block(what: &str, out: &ExecResult) -> Option<String> {
    if !(what.starts_with("baseline ") || what.starts_with("single "))
        || out.status == ExitStatus::Code(0)
    {
        return None;
    }
    let block = unhandled_block(&out.stdout, &out.stderr)?;
    Some(format!(
        "replica acceptance: {what} exited {:?}\n--- unhandled errors\n{block}",
        out.status
    ))
}

/// The line the fifth prepare step of `replicas/cal-diy.toml` inserts into
/// jsdom 22.0.0's `requestAnimationFrame`, then `return 0;` and `}`
/// (ADR-090, D2).
pub(super) const FRAME_GUARD: &str = "      if (window._document === undefined) {";

/// The frame probe's cases under `node -e` (ADR-090, D3), with the mode
/// (`patched` or `control`) and jsdom's package directory as arguments:
/// one line per case, the handle `requestAnimationFrame` gave, the
/// uncaught exceptions in 200 ms (each with whether its stack names
/// jsdom's frame loop and `get location`) and the window's `error`
/// events. `control` runs the first case only.
const FRAME_PROBE_JS: &str = r#"const [mode, dir] = process.argv.slice(1);
const { JSDOM, VirtualConsole } = require(dir);
const uncaught = [];
process.on("uncaughtException", (e) => uncaught.push(e));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const open = () =>
  new JSDOM("", { pretendToBeVisual: true, virtualConsole: new VirtualConsole() }).window;
const thrower = (text) => () => {
  throw new Error(text);
};
const line = (name, handle, events) => {
  const seen = uncaught.splice(0);
  let out = `${mode} ${name}: handle ${handle}, uncaught ${seen.length}, error events ${events.length}`;
  for (const e of seen) {
    const stack = String(e && e.stack);
    out += `; ${e && e.name}: ${e && e.message}`;
    out += `, runAnimationFrameCallbacks ${stack.includes("runAnimationFrameCallbacks")}`;
    out += `, get location ${stack.includes("get location")}`;
  }
  for (const m of events) out += `; event: ${m}`;
  console.log(out);
};
(async () => {
  {
    const w = open();
    w.close();
    const h = w.requestAnimationFrame(thrower("boneli frame probe: after close"));
    await sleep(200);
    line("after-close", h, []);
  }
  if (mode === "control") return;
  {
    const w = open();
    const h = w.requestAnimationFrame(thrower("boneli frame probe: pending at close"));
    w.close();
    await sleep(200);
    line("pending-at-close", h, []);
  }
  {
    const w = open();
    const events = [];
    w.addEventListener("error", (ev) => events.push(ev.error && ev.error.message));
    const h = w.requestAnimationFrame(thrower("boneli frame probe: open"));
    await sleep(200);
    w.close();
    line("open", h, events);
  }
})();
"#;

/// The frame probe's script: `$1` the cases, `$2` jsdom's package
/// directory from the workspace root, `$3` [`FRAME_GUARD`]. It prints the
/// package's version and the file `require.resolve("jsdom")` gives from
/// vitest's `dist`, runs the cases on the sealed package, then on a copy
/// under `/tmp` with the guard's three lines removed (exactly once, else
/// it says so), which it removes again.
const FRAME_PROBE_SH: &str = "js=$1 p=/workspace/$2 g=$3 node=/usr/local/bin/node \
     c=/tmp/boneli-jsdom-control; \
     echo \"version $($node -e 'console.log(require(process.argv[1] + \"/package.json\").version)' \"$p\")\"; \
     echo \"resolve $($node -e 'console.log(require.resolve(\"jsdom\", { paths: [process.argv[1]] }))' \
     /workspace/node_modules/vitest/dist)\"; \
     $node -e \"$js\" patched \"$p\" || echo \"patched exit $?\"; \
     rm -rf \"$c\" && cp -r \"$p\" \"$c\" || exit 98; f=$c/lib/jsdom/browser/Window.js; \
     awk -v g=\"$g\" 's == 1 { bad = bad || $0 != \"        return 0;\"; s = 2; next } \
     s == 2 { bad = bad || $0 != \"      }\"; s = 0; next } $0 == g { n++; s = 1; next } { print } \
     END { exit (n != 1 || bad || s != 0) }' \"$f\" >\"$f.boneli\" && mv \"$f.boneli\" \"$f\" \
     || echo 'control guard not removed'; \
     NODE_PATH=/workspace/node_modules $node -e \"$js\" control \"$c\" || echo \"control exit $?\"; \
     rm -rf \"$c\"; if [ -e \"$c\" ]; then echo 'control left'; else echo 'control removed'; fi";

/// The frame probe (ADR-090, D3) in the main pod: the patched jsdom
/// gives no frame after `close()` and leaves frames before it as they
/// were, vitest resolves that copy, and the same package without the
/// guard throws the `_location` error the guard removes, so the probe is
/// not vacuous. Every line is printed; an assertion names its case.
/// A Cal.diy probe: its output is the patched jsdom's, never a redacted
/// replica's.
pub(super) fn frame_probe(printer: &Out, pods: &Pods, pod: &ReplicaPodId, probe: FrameProbe) {
    let out = sh_in_pod(
        printer,
        pods,
        pod,
        &[("PATH".to_owned(), "/usr/bin:/bin".to_owned())],
        FRAME_PROBE_SH,
        &[
            FRAME_PROBE_JS.to_owned(),
            probe.jsdom.to_owned(),
            FRAME_GUARD.to_owned(),
        ],
    );
    let printed = String::from_utf8_lossy(&out.stdout).trim_end().to_owned();
    println!(
        "replica acceptance: frame probe on {}: {:?}\n{printed}\n--- stderr\n{}",
        platform(),
        out.status,
        String::from_utf8_lossy(&out.stderr[out.stderr.len().saturating_sub(6_000)..])
    );
    let expected = [
        ("version", format!("version {}", probe.version)),
        (
            "resolve",
            format!("resolve /workspace/{}/lib/api.js", probe.jsdom),
        ),
        (
            "patched after-close",
            String::from("patched after-close: handle 0, uncaught 0, error events 0"),
        ),
        (
            "patched pending-at-close",
            String::from("patched pending-at-close: handle 1, uncaught 0, error events 0"),
        ),
        (
            "patched open",
            String::from(
                "patched open: handle 1, uncaught 0, error events 1; event: boneli frame probe: \
                 open",
            ),
        ),
        (
            "control after-close",
            String::from(
                "control after-close: handle 1, uncaught 1, error events 0; TypeError: Cannot \
                 read properties of null (reading '_location'), runAnimationFrameCallbacks \
                 true, get location true",
            ),
        ),
        ("control removed", String::from("control removed")),
    ];
    let lines: Vec<&str> = printed.lines().collect();
    for (case, line) in &expected {
        assert!(
            lines.contains(&line.as_str()),
            "frame probe, {case}: no line `{line}` in:\n{printed}"
        );
    }
    assert_eq!(
        lines,
        expected.iter().map(|(_, l)| l.as_str()).collect::<Vec<_>>(),
        "frame probe: the lines"
    );
    assert_eq!(out.status, ExitStatus::Code(0), "frame probe: the exit");
}

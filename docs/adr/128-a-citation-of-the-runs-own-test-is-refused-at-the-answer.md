# ADR-128: A citation of the run's own test is refused at the answer

- Status: accepted
- Date: 2026-12-24

Amends ADR-053 D2 (argv also carries the path of the run's own
reproduction test, in the root cause job's schema). ADR-002 D2 and ADR-065
D3, the citation gate, stay as they are. #455.

## Context

The citation gate passes a root cause only when every citation of it is
`Verified` at the base commit. The root cause job works in a tree that also
holds the reproduction test the run has just written, and nothing the
adapter sent said that a citation must be into the base: only a comment in
the Rust source did. In the paid round of #444 (2026-12-23, three synthetic
cases, `claude-haiku-5-5`, 30 turns) both cases that got past triage had a
reproduction that failed on the base and the faulty line cited correctly,
and both ended at this gate, because the answer cited the new test too:

| Case | Citations at the gate |
|---|---|
| 1 | `Verified`, `Verified`, `Unverifiable` |
| 2 | `Verified`, `Verified`, `Unverifiable`, `Unverifiable`, `Verified` |

Every `Unverifiable` one names the new test. No fix job ran. `boneli debug`
takes the same path.

A refusal in the adapter's own parser cannot reach the agent. A job is one
`claude -p` with `--no-session-persistence` and is never resumed (ADR-053
D1), and the pod has ended before the answer is parsed, so a refusal there
fails the job and the run. Claude Code's schema check runs inside the
session: it answers a mismatch with a tool error, and the model calls again
(ADR-072 D11).

## Decision

### D1. The schema says what a citation is

`ROOT_CAUSE_SCHEMA` describes `citations`, `path`, `line` and `quote`: a
citation names a file as it is at the base commit and quotes it as it is
there, and the reproduction test (`test_paths` in the request file) is not
there. The rule is in what the adapter sends, so it does not depend on the
operator's playbook. `citations` also gets `minItems: 1`: an empty list
always fails the gate (`NoCitations`), and refused in the pod the agent can
still correct it.

### D2. The schema of a job excludes the test it runs with

The path of a citation gets `"not":{"const":"<path>"}` with the path of the
run's own test (`root_cause_schema`). Claude Code then hands an answer that
cites the test back, and the agent corrects it in the same session. Nothing
else is refused there: a wrong quote or a path that is nowhere reaches the
gate as answered.

The run's own test is the file its patch adds, read from
`Git::patch_between(base, base + test)`: exactly one change, nothing before,
a regular file after. That is the only shape the reproduction gate passes
(ADR-065 D4), so a run that reaches the root cause job has it. Anything else
excludes nothing. A path that exists on the base can therefore never be
excluded, and a citation of it is judged on the base text.

### D3. The gate decides as before

The gate, `CitationStatus`, the ports, the event log and the replay do not
change. The check in the pod is not trusted (ADR-053 D1): a citation of the
test that still arrives is `Unverifiable` and fails the gate, and so does an
analysis that cites nothing else. The refusal only makes the agent answer
again; the gate judges the new answer by the same rule, so every citation
that counts is still verified on the base.

### The numbers

- **5 refused answers** end the job. The bound is Claude Code's own
  (measured below), not ours. Each costs one turn, inside the job's
  `--max-turns` and cost cap.
- **1,050 bytes** is the constant schema (412 before).
- **25,639 bytes** is the longest schema: 1,050, plus 19 for
  `,"not":{"const":""}`, plus 6 × 4,095 for a path of `PATH_MAX` less its
  NUL in which JSON escapes every byte to `\u00XX`. One argument may have
  131,071 (`MAX_ARG_STRLEN` less the NUL). ADR-053 D2's total for argv and
  environment goes from under 405,100 to under 430,400 bytes, of 2,097,152.

## Measured

At planning and in check T15 of `agent::real::real_claude_in_the_pod`: the
pinned Claude Code 2.1.332 on a scripted Messages API, no model.

- Case 1 was answered `Output does not match required schema:
  /citations/2/path: must NOT be valid`; case 2 named `/citations/3/path`
  too. The corrected answer ended the job, one turn more each.
- The schema reached the API byte for byte as the input schema of the
  `StructuredOutput` tool.
- An agent that never corrects ended after 5 refused answers with
  `error_max_structured_output_retries`, which is a failed job.
- A wrong quote and a path that is nowhere were not refused.

**The real Messages API accepts `not`.** One pass of the live test
`live_jobs_edit_and_store_transcripts` on 2026-12-24 (model
`claude-haiku-5-5`, linux-x64): `root_cause.api_refused_schema: false`, and the
`root_cause` job ended with the citation it was asked for after 3 turns and
1,158 µUSD (the pass: 5,522 µUSD). The job asks for a citation of the base,
so no answer was refused in it (0 schema refusals): that a real model obeys
a refusal is not measured.

## Consequences

- Both cases above reach the gate with base citations only, once the agent
  drops the others, and a run that cited its test alone can still find a
  citation that counts.
- It depends on the model obeying the refusal. That is not measured on a
  real model; a paid round needs its own approval.
- Should the API refuse the schema, every root cause job fails with an HTTP
  400, and `boneli bench` counts a 400 as the agent's miss (ADR-119, known
  limits), so a round would not make it obvious. The way back is
  `JobKind::schema_for` returning the constant, which keeps D1.
- A path the reproduction job chose, which a ticket can influence, now
  stands in argv and in the tool's definition, where only constant text
  stood. The model gets it in the request file already; it is a JSON
  string there, and no shell reads it.
- A refused answer uses up a turn, so at a tight `--max-turns` a job can
  fail where the gate would have failed. A job that fails this way, or after
  5 refused answers, logs no analysis and no citations, so `boneli bench`
  scores its localization as missed, where a run that ended at the gate could
  still score a hit.
- An agent whose only evidence was its own test can swap that citation for
  any line that is on the base, leave the analysis as it was, and pass the
  gate. The gate checks that a citation is true, not that it supports the
  analysis; that was so before, but the refusal now prompts for another
  citation. How often a real model does this is not measured. The fix still
  has to pass its own gate.
- Another spelling of the test's path (`./test/x`, an absolute path) is not
  excluded. The gate fails it as before.
- Benchmark rounds from before and after this change are not comparable for
  the root cause job.
- A release of Claude Code that changes its check turns T15 red when the pin
  moves; the gate still decides.

## Alternatives considered

- **Keep failing the gate, with the descriptions alone.** Costs nothing, but
  an agent that cites its test anyway still loses the run, with the root
  cause found.
- **Set a citation of the test aside and judge the others.** It would pass
  both cases without a correction. But the gate would then pass answers that
  hold unverified citations, and a mistake in telling the run's own test
  from any other absent path would be a false pass. It also needs a new
  `CitationStatus`, the test in the `Verifier` port, a change of the log's
  format and a rule for what the pull request may show; done in the adapter
  instead, the log would hold an answer the agent did not give.
- **Refuse it in the adapter's parser.** The agent never sees that refusal
  (Context).
- **Exclude every path that is not on the base.** It needs the whole tree in
  the schema, and a wrong quote would still pass it. The gate judges those.

# ADR-069: Transcript references in the run log

- Status: proposed
- Date: 2026-12-08

Amends ADR-002 D1 (the error list and what a finished run keeps), ADR-004
D1 and D4 (the `Agent` port's reports and `JobFailure`), ADR-012 D3 and
ADR-023 D7 (the log format and its readers) and ADR-053 D1 (what the
Claude Code adapter's records are for); D7 words each amendment.

## Context

An agent job leaves a transcript: what the model was sent, what it
answered and which tools it ran. ADR-053 stores it through the `Evidence`
port and names its reference in every failure detail of the Claude Code
adapter, but the run log does not name it. A run that delivered a pull
request has no machine-readable link from its `FixWritten` event to the
session that wrote the fix, and a run that failed has the reference only
as text inside a detail, and not at all when the detail was cut at
`MAX_DETAIL_BYTES` or when the store failed. ADR-053's consequences left
this to #196.

Five facts are different, and an `Option<EvidenceRef>` would fold four of
them into one `null`:

1. the model ran and its transcript is stored;
2. the adapter keeps no transcripts (the in-memory adapter, a future one
   that runs no model);
3. no model ran in this job (a failure before the model, or a job that is
   not an agent's);
4. a model may have run but no transcript was stored (the sandbox's exec
   failed, or the store did; an exec error does not tell whether the
   program started, so a model may or may not have run);
5. the event is not an agent job's.

The fourth is the gap this issue is about: money may have been spent and
nothing can be audited. It must be visible in the log, not a `null` next to the
harmless second and third.

## Decision

### D1. The value

`boneli_domain::Transcript`, four cases:

- `Stored(EvidenceRef)`: the job's transcript, stored in the `Evidence`
  store the run uses.
- `NotProduced`: the adapter keeps no transcripts.
- `NotRun`: no model ran in this job.
- `NotStored`: a model may have run, but no transcript was stored. An
  exec error from the `Sandbox` port does not say whether the program
  started (a failed spawn and a kill after claude began look the same),
  so `NotStored` claims only that no transcript exists, not that a model
  ran. `NotRun` stays a firm "no model ran".

The fifth fact of the context is the absence of the field: only agent
events carry one.

### D2. The events, the domain rule and `Run::transcripts`

`TriageFinished`, `ReproductionWritten`, `RootCauseProposed`, `FixWritten`
and `JobFailed` gain a `transcript` field, declared last.
`EventKind::is_agent_result` names the first four, and
`RunEvent::transcript()` reads the field.

- **The domain rule:** a `JobFailed` while the run waits for a kind that
  is not an agent result (`ReproductionChecked`, `CitationsChecked`,
  `PatchChecked`, `FixVerified`, `QuestionsPosted`, `PullRequestOpened`)
  must carry `NotRun`; anything else is
  `DomainError::TranscriptOutsideAgentJob(awaiting)`, a caller error: not
  charged, run unchanged. It is checked in step 2 of `handle`, after the
  blank-text check, so a blank detail with a transcript is
  `BlankEventField` first. Over every waiting state that is 10 states × 4
  values = 40 `JobFailed` events: 4 × 4 + 6 × 1 = 22 accepted, 6 × 3 = 18
  rejected.
- An agent result accepts all four values. Whether an adapter tells the
  truth is the contract suite's question (D4), not the domain's.
- **`Run::transcripts()`** keeps one `JobTranscript { job, transcript }`
  per answered agent job, in event order: every accepted agent result, and
  every `JobFailed` while the run waits for an agent result (with `job` the
  awaited kind). The entry is appended before step 3 (the charge and the
  budget), so it stays when the result crosses the budget
  (`BudgetExceeded`) or is invalid (`InvalidAgentOutput`). Equal
  references (two jobs whose transcripts have the same bytes) are two
  entries. A run rejected at intake, or one with no agent answer yet, has
  none.
- `Run` holds the list, and the replay tests compare `Run` whole, so
  replay rebuilds it from the log with no further test.

The domain corpus grows from 70 to 76 scenarios: `transcripts-not-produced`,
`transcript-not-stored`, `agent-failed-before-model`,
`transcript-outside-agent-job`, `blank-detail-before-transcript-rule` and
`transcript-kept-over-budget`.

### D3. The port and `DebugTicket`

`TriageReport`, `Written` and `RootCauseReport` carry `transcript`.
`JobFailure::new` gives `NotRun`, which is true of every `Verifier` and
`Forge` failure and of an agent failure before the model;
`with_transcript` sets another, and `transcript()` reads it.

`DebugTicket` copies the value into the event:

| What happened | Transcript in the event |
|---|---|
| agent `Ok(report)` | `report.transcript` |
| agent `Err(failure)` | `failure.transcript()` |
| agent `Ok`, then storing its content fails | the report's transcript |
| agent answered, then the clock's second reading went backwards | the job's transcript |
| the clock's first reading went backwards, before the call | `NotRun` |
| an evidence load fails before the agent call | `NotRun` |
| a verifier, patch-check or forge job fails | `NotRun` (a `Verifier` or `Forge` failure's own transcript is ignored) |

`DebugTicket` does not read the reference back. A `get` per job would
cost a read of up to `output_bytes` (1 MiB in the tests, more in
production) to prove what the adapter's own `put` returned, and a
failing `get` would leave no good answer: ending the job turns a
delivered fix into a failure over an audit link, and logging `NotStored`
would contradict the adapter. The adapter's honesty is checked where it
can be, in the contract suite (D4).

This holds only when the adapter stores into the same `Evidence` store
that `DebugTicket` is given. That is a requirement on the composition
root (#32): one store per run, handed to both.

### D4. The contract clause `transcript-stored`

The `Agent` suite gains the clause `transcript-stored`, checked after
`silent-failure-detail`, with 12 sub-checks: for each of the 4
operations, `<operation>/succeeds`, `<operation>/after-model` and
`<operation>/before-model`. The adapter says whether it keeps transcripts
(`Produces::Transcripts` or `NoTranscripts`), and the caller gives a fresh
adapter set up for each `JobEnd` together with the `Evidence` store it
writes to (`Transcribed`).

- `succeeds`: `Ok`, and `Stored(r)` with `evidence.get(r)` `Ok` under
  `Transcripts`, `NotProduced` under `NoTranscripts`.
- `after-model`: `Err`, the same rule.
- `before-model`: `Err` and `NotRun`.

A violation's detail starts with the sub-check's name. Each sub-check has
one mutant in the mutant table (ADR-004, D2): a dangling reference on
success, a dropped transcript after the model (a forgotten
`with_transcript`) and a claimed transcript before it; 12 more mutants
(`NotRun` on success and the two lies of an adapter without transcripts)
are regression mutants, so the table stays one mutant per case. The
contract counts go from 109 clauses and 137 mutant cases to 110 and 149.
Two rows in `vacuous_fixture_violations` show that a fixture which never
reaches the model, or whose store does not hold its references, fails the
clause.

`boneli-memory` passes the suite under both answers, and each answer
fails the other's suite at its first sub-check that runs a model.

### D5. Log format 3

`boneli-store-fs` writes and reads **version 3** only. The five events end
in `"transcript":{"kind":"Stored","reference":s}`,
`{"kind":"NotProduced"}`, `{"kind":"NotRun"}` or `{"kind":"NotStored"}`.
Decoding stays strict and canonical (ADR-012, D3): exact keys in order,
known kinds, the reference through `EvidenceRef::parse`, so a look-alike
kind (`stored`, `St` + Cyrillic `о` + `red`) is an unknown variant and a
blank reference is refused.

**Logs of versions 1 and 2 are refused**, with "a log before version 3,
whose events name no transcript". Their agent events have no value to
read: reading them as `NotRun` would be false, and a fifth case for "the
log predates this" would live in the domain for good, for logs of a
runner that has not shipped (the repository has no release tag yet). A re-run whose
previous run is such a log fails closed with `Store(Unavailable)` before a
run id is taken.

The limits stay. `MAX_DEPTH` stays 6: the transcript object is two levels
below the event, `PatchChecked`'s violations are deeper (ADR-023, D7).
`MAX_VALUES` (65,536) binds first, as before:

- `TriageFinished` with a `Stored` transcript is 11 + n values for n
  questions (the 8 of before plus the object, its `kind` and its
  `reference`), so 65,525 questions fit, 3 fewer than before;
- `RootCauseProposed` is 10 + 5n values for n citations, so 13,105 fit
  (65,535 values) and 13,106 (65,540) do not, as before (7 + 5n gave
  13,105 too).

`MAX_LINE_BYTES` (8 MiB = 8,388,608 bytes) still holds the largest
`JobFailed`: a detail at `MAX_DETAIL_BYTES` (1,048,576) of control bytes
is 6,291,456 bytes escaped, and the rest of the line with a `sha256:`
reference is 233 bytes, so 6,291,689 bytes, 2,096,919 under the limit. A
reference escaped at 6 bytes per byte would fit up to
(2,096,919 + 71) / 6 = 349,498 bytes; a `sha256:` reference is 71.

### D6. Claude Code

`boneli-agent-claude-code` maps its ends:

- the 9 failures before the claude exec (`before()`: the egress broker's
  name, the fetch, the test that does not apply or cannot be read (2),
  the request, the snapshot, the pod's creation, and the writers or
  services) give `NotRun`;
- the exec failing in the sandbox (no output to read) and a failing
  `Evidence::put` give `NotStored`; for the exec failure this includes a
  program that never started, which the port does not tell apart;
- the 17 failures after claude ran (`after()`) and a judged failure with a
  stored transcript give `Stored(r)`, as do the 4 successes, `r` being the
  reference in the job's record.

The job that ran cleanly holds its reference by type (`Done.transcript`),
so no success path can name another. `JobRecord.transcript` stays
`Option<EvidenceRef>`; the record keeps the playbook, status, charge and
result figures, and the run log now names the transcript.

### D7. Amendments

- **ADR-002 D1:** the caller errors include a `JobFailed` that names a
  transcript while the run waits for a job that runs no model
  (`TranscriptOutsideAgentJob`). A finished run keeps, besides the
  evidence it collected, the transcript of every agent job it got an
  answer for.
- **ADR-004 D1 and D4:** the agent reports and `JobFailure` carry a
  `Transcript`; `JobFailure::new` names none (`NotRun`).
- **ADR-012 D3 and ADR-023 D7:** the format is version 3 (D5); readers
  refuse versions 1 and 2, so ADR-023 D7's reading of version 1 logs ends.
- **ADR-053 D1:** the run log names the transcript (D6); the adapter's
  records keep the rest.

## Consequences

- Every answered agent job has exactly one entry in the run and one value
  in its log line, and the value survives disk and replay. The app corpus
  grows from 2,978 to 3,131 scenarios (40 to 44 hand-written, 34 to 38
  bases, 2,938 to 3,087 fault scenarios, 171 to 175 exact expectations).
- `NotStored` makes a possibly spent but unauditable job visible to whatever reads
  the log, but does not fail the job by itself: the adapter decides, and
  the Claude Code adapter fails it (ADR-053, D8).
- Logs written before this change are unreadable. No runner has shipped,
  so none exist outside test stores.
- The reference is trusted as the adapter gives it (D3). An adapter that
  names a reference in another store, or one it never put, is caught by
  the contract suite on the paths the suite drives, not on every path in
  production.

## Alternatives considered

- **`Option<EvidenceRef>`.** `null` would stand for four facts, among them
  the store failure after the model ran that this issue exists to show.
- **The transcript's bytes through the port, stored by `DebugTicket`.**
  Reverses ADR-053 D1/D8 (the adapter stores it and names it in every
  failure detail), and does not fit #20, where the gateway, not the agent
  adapter, stores transcripts by hash.
- **A thirteenth event, `AgentJobFailed`.** The pair table grows from 144
  to 156 (12 states × 13 kinds) for a fact the awaited kind already gives.
- **The detail text alone** (the state before this ADR). Not
  machine-readable, gone when the detail is cut, and absent when the store
  failed.
- **A re-read in `DebugTicket`.** See D3.

## Accept when

The PR merges with the replay gate green and, if the main session keeps
the live run, that run shows `Stored` for both of its jobs.

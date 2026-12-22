# ADR-115: The contamination probe

- Status: proposed
- Date: 2026-12-22

#360. A model that saw a case's fix before its cutoff can score on the
case by memory. ADR-100 D8 excludes such a case from a measured round
when a probe record of the round's model has `hit` true, and left the
job that writes those records to a follow-up. This is that follow-up.
It lands in two parts. Part 1 (this ADR, proposed) adds the rule, the
port, the records the program writes and the use case, with no model.
Part 2 adds the Claude Code job behind the port and the by-hand and live
probes, and accepts this ADR with the live probe's numbers.

## Context

ADR-100 D8 reads a `Probe` (model, day, paths, hit) and counts a case as
contaminated when a record of the round's model byte for byte has `hit`
true. Until now only the author wrote records, by hand, as
`[[probe]]` entries of `case.toml`. Three things stop a program from
writing there:

- `case.toml` is part of the stamp (ADR-100 D5): a record written into it
  makes the build record stale, so every probe would force a rebuild and
  drop the case from every calibration at the old stamp.
- Nothing judges a guess: the author decides `hit` by eye. A program
  needs a rule for what a model's answer is and when it names the fix.
- Nothing bounds what a probe may spend or what a model sees: the job
  must see the ticket a measured round's agent sees and nothing of the
  hidden part, and a set must not cost more than the operator allows.

## Decision

### D1. The port: `ContaminationAgent`

`boneli-app` (`contamination.rs`) gets one job port,
`ContaminationAgent::guess_paths(&GuessRequest) -> Result<GuessReport,
JobFailure>`. The request holds the case's ticket and nothing else:
`guess_request` takes the visible part, clones its ticket and sets its
key to `CASE-1` (`neutral_key(0)`, the key a measured round's first
request has), so no case id, commit or hidden value reaches it, and two
cases with equal tickets give equal requests. The report holds the paths
as the model gave them, the job's cost in micro-USD and its transcript
(ADR-069). A failed job is a `JobFailure` with its cost. Its contract
suite (`contract::contamination_agent`) has the one clause every job
port has, `silent-failure-detail`; `MemoryContaminationAgent` in
`boneli-memory` answers from a script and records every request.

### D2. The rule: `judge_guess`

`boneli_domain::judge_guess(paths, truth)` gives a hit, a miss, or a
`GuessRefusal`, in this order:

1. no paths: `NoPaths`;
2. more than `MAX_GUESSED_PATHS` (5): `TooMany { count }`;
3. each path in order, the first that is no path refused as
   `Path { index, problem }`: the citation path rule (`path_problem`:
   blank, absolute, a backslash, a NUL, an empty, `.` or `..`
   component), then more than `MAX_GUESSED_PATH_BYTES` (4,095) bytes,
   then a first or last character that is white space or a Unicode
   `Default_Ignorable_Code_Point` (`EdgeBlank`), then a control character
   anywhere (`Control`);
4. a hit when any path equals a truth span's path byte for byte;
5. otherwise, a path that is a truth path with a line suffix (`:12`,
   `:12:3`, `#L12`, `#L12-L14`) is `LineSuffix { index }`;
6. otherwise a miss.

A refusal is a failed probe and writes no record: a miss lets a case
count, so an answer the rule cannot judge byte for byte fails closed
rather than reading as one. A refused path fails the whole guess even
when another path of it would hit. A line suffix of a truth path names
the file, so a miss would under-report it; it is refused for the same
reason. Paths are kept as given and duplicates count toward the cap.

The numbers. **5 paths**: one truth path among the guesses is a hit, so
every path past what a model that remembers the fix needs adds chance
hits only. Merged fixes change a median of 2 files and a p90 of 12
(ADR-013, 769 merged human fixes), and the truth holds the root cause's
spans, which may be fewer files than the fix touches; 1 could miss a
model that names another file of the fix first, and 12 would let a model
list a directory. 5 covers the median fix twice over and is the
operator's choice at #360's STOP 1. **4,095 bytes**: Linux `PATH_MAX`
(4,096) less its NUL, the bound `patch::MAX_TARGET` uses; no path of a
checkout opens through a longer one.

Known limits:

1. A look-alike of a truth path (Cyrillic or fullwidth letters) and a
   path in another ASCII case are misses. Folding them would need a rule
   for which look-alikes a file system tells apart, which differs by file
   system; a model that remembers the fix names its path as written.
2. The probe cannot tell memory from information the ticket gives. A
   ticket that names the buggy file makes the case a hit and excludes it,
   which is what ADR-100 D3 and D8 intend for a leaky ticket; the counts
   per set show how many cases a model hit.

### D3. Records the program writes

`Cases` gets `write_probe(id, stamp, probe)`, and `Case` a field
`probes`, the records it wrote, beside `hidden.probes()`, the author's.
`RunBench` (ADR-100 D8) reads both: a hit of the round's model in either
makes a measured round's case `Contaminated`, and a control round reads
neither. This amends ADR-100 D5 (a read also reads the written records,
outside the stamp) and D8 (the follow-up job is `ProbeCases`, D4);
ADR-100 itself is not edited.

**Outside the stamp.** A written record is not part of the stamp, so a
probe keeps the stamp, the build record and every calibration that holds
the case at that stamp (`Calibration::holds`). The contract clause
`probe-keeps-the-stamp` checks it.

**Judged again on every read.** The truth can change after a probe (the
author fixes a span and builds again: a new stamp, the records kept). So
`check_probe_record` (the port's, one for every adapter) judges each
record against the current truth on every read: the model rule, then the
paths by `judge_guess`, then `hit` equal to what the paths give. A
record that fails is `Invalid` naming `probes.model`, `probes.paths` or
`probes.hit`, so a stale judgement is never counted and the operator
removes the file and probes again. `write_probe` runs the same check
before it writes.

**Order of `write_probe`.** `UnknownId`; any error `read` gives;
`NotBuilt` with no build record (only a built, current case's truth was
checked against its base, and a truth path with a typo would make every
guess a miss); `Stale` when the stamp given is not the current one (an
edit between the probe's read and its write); `AlreadyProbed` when a
written record of the same model, byte for byte, exists; then
`check_probe_record`. Create-only per model: of two writers of one model
at most one succeeds. Replacing or expiring a record is the operator's:
they remove the file. `NotBuilt` and `AlreadyProbed` carry no
`FaultOrigin`, as `AlreadyBuilt` carries none (ADR-087).

**The model.** At most `MAX_PROBE_MODEL_BYTES` (128) bytes, not blank,
no control character (`probe_model_problem`): 128 is the Claude Code
adapter's `MAX_MODEL_BYTES`, so every model a job can run under fits,
and a control character could not be told apart in a record or a line.
The model is the exact id the job ran under (D5).

**The file adapter.** `TomlCases` keeps a case's records in
`<case>/probes/<SHA-256 of the model>.toml`: 64 lowercase hex digits of
the model's bytes and `.toml`. A model holds any character but a control
one, so its own bytes make no safe file name; its hash does, and one
model has one name, which makes the write create-only by the file
system. A record has exactly the keys `format = 1`, `model`,
`probed_on`, `paths` and `hit`. The write mirrors `write_built`: after
the checks, `probes/` is made at mode 0700 where it is absent, the
record goes to `.probe.toml.tmp-` and 32 random hex digits in it
(`O_EXCL`, 0600), is synced, linked to its name (`EEXIST` is
`AlreadyProbed`), the temporary name removed, `probes/` synced, and the
case directory too when the call made `probes/`. A read opens `probes/`
beneath the case directory under the same `openat2` rules as every case
file: absent means no records; a link, a file or a mount there is
`Invalid` naming `probes`; names starting with `.` are skipped; any other
name not of the record form is refused; a name that is not the hash of
its record's model is `probes.model`.

- `MAX_PROBE_TOML` = **65,536 bytes** per record. The largest record the
  rules admit is a model of 128 bytes and 5 paths of 4,095 bytes. Neither
  holds a control character, so TOML escaping at most doubles them (`"`
  and `\`): 5 × (2 × 4,095 + 4) = 40,970 bytes of paths with their quotes
  and separators, 2 × 128 + 2 = 258 of model, and under 150 of comment,
  keys and other values, 41,378 bytes in all, rounded up to the next
  power of two. A compile-time assertion in `probe_file.rs` holds the sum
  under the cap, and `probe_record_round_trip` writes that record (a
  model of 128 `"` and paths of `lib/` and 4,091 `"`).
- `MAX_PROBE_RECORDS` = **64** per case: one per model the case is probed
  with. A read then takes at most 64 × 65,536 = 4,194,304 bytes of
  records. 64 bounds the read; it is no measured need. A 65th is
  refused, never cut: a dropped hit would let a contaminated case count.

`MemoryCases` keeps records per case and model, and `put_probe` stores
one with none of the checks, as an operator's copy of a records
directory would be, so the contract's `probe-hit-is-judged-again` can
plant a stale judgement.

Contract clauses of `Cases`, each with a mutant: `probe-round-trip` (a
`"`, a path outside ASCII and five paths of 4,095 bytes read back),
`probe-is-create-only`, `probe-keeps-the-stamp`,
`probe-needs-a-current-build` (unknown, unbuilt, another stamp, an edit
since the build) and `probe-hit-is-judged-again` (through the port and
stored raw by the author).

Known limit 3: a record is not authenticated. Whoever can write the case
set can write a record that says miss, as they can write a case; the case
set is the operator's (ADR-100 D11).

### D4. `ProbeCases`

`boneli-app` (`probe_cases.rs`) runs the probe over a set, or the one
case `only` names. Before any read it refuses a model that fails the
model rule, a job cap of 0 and a job cap over the set cap, and an `only`
the set lacks (after `ids`, before any case is read or called). Then for
each id ascending:

1. read it: `Stale` is skipped, any other error ends the run; no build
   record is skipped as `NotBuilt`;
2. a record of the run's model, the author's or a written one, skips it
   as `AlreadyProbed`;
3. a job starts only when the charges so far plus the job cap stay
   within the set cap, an equal sum included and a sum past `u64::MAX`
   not; otherwise this case and every later one are `OverBudget` with no
   read and no call;
4. the agent gets `guess_request(&case.visible)`; what the job reports is
   charged, a failed job's cost included, saturating;
5. `judge_guess` decides: a refusal is a failed probe with no record; a
   hit or a miss is written through `write_probe` with the stamp of the
   read in step 1. `AlreadyProbed`, `Stale` and `NotBuilt` from the write
   are skips; any other error ends the run.

The report keeps, per case, the outcome, the charge, the paths and the
transcript, for the operator only; `ProbeReport::render`, the one text
that may be published, prints counts: cases, hits, misses, failed jobs,
refused guesses, each skip and the total charged.

Known limit 4: the set cap counts actual charges, and a job may cost
more than its cap (claude checks `--max-budget-usd` between turns, so a
job can pass it within its last turn). A set's total is then at most the
set cap plus one job's overshoot past its cap.

### D5. The model is the exact id

A record names the model the job ran under, and ADR-100 D8 compares it
with a round's model byte for byte. An alias (`sonnet`) names different
models over time, so a record under an alias says nothing about the
model a later round runs. The run's model is therefore the exact model
id, and part 2's job fails unless the model's usage report names that id
(operator at #360's STOP 1). Part 1 takes the run's model as given.

## Consequences

- A case can be probed without a rebuild and without losing its
  calibrations; a probe of a new model adds a file and touches nothing
  else.
- A changed truth makes a stale record refuse the case's read until the
  operator removes it: a run fails loudly instead of counting a wrong
  judgement.
- `Case` has a new field, `Cases` a new call and `CasesError` two
  variants; every adapter and wrapper in the workspace implements them.
- The two-process replay gains the `ProbeCases` corpus
  (`boneli-replay-check/src/probe_app.rs`) and the build matrix two
  error kinds (197 → 207 scenarios).
- Nothing in this part calls a model; part 2 adds the job and the probes
  that do.

## Alternatives considered

- **Write the record into `case.toml`.** Every probe would make the
  build stale and drop the case from its calibrations. Rejected.
- **Stamp the records too.** Same cost: a probe would change the stamp.
  Rejected.
- **Judge `hit` once, at the write.** A truth edited and built again
  would keep a judgement made against the old truth, and a miss there
  lets a contaminated case count. Rejected for the judgement on every
  read.
- **Name the file by the model.** A model's characters are not all safe
  in a file name (`/`, `..`), and escaping them is a second format to
  get right. The hash is fixed-length and safe. Rejected.
- **Let a refusal read as a miss.** It fails open: a model that answers
  `lib/sum.js:12` remembers the file. Rejected.

## Accept when

Part 2's live probe (`bench::probe_live`) on the real API writes a record
through `TomlCases::write_probe` that reads back in `Case::probes`, with
its cost printed and every egress record the API host, and its numbers
are added here.

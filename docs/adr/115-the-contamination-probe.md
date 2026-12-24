# ADR-115: The contamination probe

- Status: accepted
- Date: 2026-12-22, accepted 2026-12-23 with part 2

#360. A model that saw a case's fix before its cutoff can score on the
case by memory. ADR-100 D8 excludes such a case from a measured round
when a probe record of the round's model has `hit` true, and left the
job that writes those records to a follow-up. This is that follow-up.
It lands in two parts. Part 1 adds the rule, the port, the records the
program writes and the use case, with no model. Part 2 (D6) adds the
Claude Code job behind the port and the by-hand and live probes; this
ADR was accepted with the live probe's numbers (D6).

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
(ADR-069). Part 2's answer schema and playbook ask for at most 5 bare
paths relative to the repository's root, one per entry, with no line
numbers, quotes or URLs; D2 reads the common forms a model writes anyway. A
failed job is a `JobFailure` with its cost. Its contract
suite (`contract::contamination_agent`) has the one clause every job
port has, `silent-failure-detail`; `MemoryContaminationAgent` in
`boneli-memory` answers from a script and records every request.
Part 2 gives the port a second method, `model`, the exact id its jobs
run under ("One model per run" in D6), which
`MemoryContaminationAgent::new` takes.

### D2. The rule: `judge_guess`

`boneli_domain::judge_guess(paths, truth, upstream)` gives a hit, a
miss, or a `GuessRefusal`, in this order:

1. no paths: `NoPaths`;
2. more than `MAX_GUESSED_PATHS` (5) entries: `TooMany { count }`;
3. a hit when any entry names a truth span's path: equal to it byte for
   byte, or in one of the written forms below;
4. more than 5 paths named in all: `TooMany { count }`, each entry
   counted by its runs of path characters (a path character is a letter
   or digit of any script or one of `/ . _ - + @ ~`) that can be a
   listed path, those that hold a `/` or a `.` once their trailing `.`
   are left out, a truth path the entry holds as in step 5 counting as
   one whatever its characters;
5. a hit when any entry holds a truth span's path with no path
   character next to it on either side: `**lib/sum.js**`,
   `lib/sum.js (sum)`, ` lib/sum.js`; a run of `.` after it, then no
   path character, ends it as a sentence does (`in lib/sum.js.`,
   `lib/sum.js...`), while `lib/sum.js.bak` is another path;
6. each path in order, the first that is no path refused as
   `Path { index, problem }`: the citation path rule (`path_problem`:
   blank, absolute, a backslash, a NUL, an empty, `.` or `..`
   component) of the path without a leading `https://` or `http://`, or
   else without one leading `./` or `/`, then more than
   `MAX_GUESSED_PATH_BYTES` (4,095) bytes, then a first or last
   character that is white space or a Unicode
   `Default_Ignorable_Code_Point` (`EdgeBlank`), then a control character
   anywhere (`Control`);
7. otherwise a miss.

**One rule for what may name the truth.** A refusal writes no record,
so the case stays unprobed and counts in a measured round, as after a
failed job; a miss lets it count too. A hit only excludes it. So every
path that names or holds a truth path makes a hit, judged before any
refusal, also beside a path that is no path: a refusal and a miss are
left only for a guess none of whose paths can name a truth path (review
run 2 of #360 part 1). A form the rule does not read but that holds the
truth path on its own (no path character next to it) is a hit for the
same reason: the model may remember the file, and a hit is the outcome
that keeps the case out. The one exception is the cap: a guess of more
than 5 paths is refused before it is read, since past the cap a hit can
be chance (the numbers below), and part 2's answer schema holds an
answer to 5.

**The cap on a list in one entry** (review run 3 of #360 part 1, review
run 1 of part 2). An entry that lists paths (`a.js, b.js, c.js`) holds
each of them as step 5 reads it, so one entry could get around the cap
and make a shotgun answer a hit; step 4 counts what the entries name by
their runs of path characters that can be a listed path
(`boneli_domain::guess_path_runs`), which gives one run per path of
such a list. The count comes after step 3 and counts a held truth path
as one, because a path need not be one run: Next.js and Remix paths
hold `[ ] ( ) $` (`apps/web/app/(booking-page-wrapper)/[user]/[type]/page.tsx`
is 7 runs of path characters, 4 of them with a `/` or a `.`). Counted
plainly, before the hit, such an answer from a model that remembers
the fix was refused, so its case counted in every round. Now an entry
that names the truth is a hit whatever the runs (it reads as one path
in a written form), and a held truth path costs one run, so only a
list of more than 5 paths is refused; a guess with no truth path in it
is counted the same way, and past 5 it is the same refusal.

**What the count reads as a path** (review run 2 of #360 part 2). Every
run of path characters counted as a path, the words and numbers beside
a held truth path were paths too: `["lib/sum.js (sum)", "lib/b.js (add)",
"lib/c.js (mul)"]`, the step-5 form, was 6 runs and refused, and so were
`["lib/sum.js, line 12", "lib/b.js, line 20"]` and one entry with a
note in prose after the path, each an answer that names the fix file.
So a run counts only when it holds a `/` or a `.` once its trailing
`.` (a sentence's end) are left out: every path of a list of files
(`a.js`, `lib/b.js`, `.gitignore`, `lib/`) still counts, and six of them in
one entry, the truth among them, are still the cap's refusal, so the
list of review run 3 of part 1 does not get around the cap. A word, a
line number or a note adds nothing; a line reference (`lib/sum.js:12`)
is one path, a path with a space (`lib/my file.js`) two. Rejected: to
count the other runs only in an entry that holds no truth path, since
then one entry that holds the truth could list any number of paths.
Known limits: a name with neither `/` nor `.` (`Makefile`, `LICENSE`)
is not counted unless it is the held truth path, so a list of such
names in one entry can pass the cap; and an abbreviation or a decimal
in prose (`e.g.`, `1.5`) counts as a path, which can refuse a long
note, a refusal and never a miss. ADR-126 makes an entry whose first
path is a held truth path a hit before the count, and states what stays
of these limits.

**Written forms.** A model that remembers the fix may name its file the
way people write a path in text, and byte equality would read each of
these as a miss. So a guessed path also names a truth path when, with
these parts left out, it equals one (review runs 1 and 2 of #360
part 1):

1. a trailing `.`, `,`, `;` or `:`, as often as it has one (a path that
   ends a sentence or a list item);
2. one pair of equal backticks, quotes or apostrophes around it, as often
   as it has one, also around a path with a line reference;
3. one line reference at its end: `:<n>`, `:<n>:<n>`, `:<n>-<n>`,
   `#L<n>`, `#L<n>-L<n>`, `#L<n>-<n>`, ` (line <n>)` or
   ` (lines <n>-<n>)`, `<n>` one or more ASCII digits (an editor's
   position, a compiler's, GitHub's line anchors, prose);
4. one leading `./` or `/` (a path from the working directory, the usual
   form in a JS/TS project, or from the repository's root);
5. a diff side `a/` or `b/` in front, also after a `+++ ` or `--- `
   header, and either side of a `diff --git a/… b/…` line (a remembered
   diff);
6. a forge URL in front, with or without its scheme and its host:
   `<host>/<owner>/<name>/<view>/<ref>/`, `<view>` one of `blob`,
   `tree`, `raw` and `blame`, also after GitLab's `/-/` with any number
   of groups before it, and `raw.githubusercontent.com/<owner>/<name>/
   <ref>/`; a first component holding a `.` is the host; a `?` query or
   `#` fragment after the path is left out;
7. the case's upstream (`base.upstream`, `owner/name`) in front,
   compared in ASCII case only, as forges compare repository names.

Every candidate keeps the original too, so a truth path that itself
looks like a written form (`lib/v1.`, `a/x.js`, `lib/sum.js:12`) is
still found by equality. A false hit costs the round a case (it is
excluded), a false miss lets a case the model remembers count, so the
forms lean to hits: a remembered diff header `a/x.js` over a real file
`a/x.js` is a hit on `x.js`, and so is a URL path without its host over
a real folder layout `<a>/<b>/blob/<c>/`. A different file stays a miss:
a longer path that ends in a truth path (`src/lib/sum.js` for
`lib/sum.js`), one with more after it (`lib/sum.js.bak`, `lib/sum.jsx`),
a prefix that is no diff side, no forge URL and not the case's
`owner/name` (`other/lib/sum.js`), and a URL with a view the list lacks.

The repository's `name` alone in front (`widgets/lib/sum.js`) is not
read (review run 2): many trees hold a folder of the repository's name
beside the root (Python's `<name>/` package beside `conftest.py`), so
`astropy/conftest.py` for the truth `conftest.py` is a different file
there, and reading it would exclude an honest case. It is then a miss
like any longer path, since the rule cannot tell `widgets/lib/sum.js`
from `src/lib/sum.js` without the tree. Excluding cases on every such
path would trade every case whose truth has a same-named twin for the
cases a model names under the repository's name, which part 2's answer
schema asks it not to do (D1); `owner/name` in front is kept, since a
tree whose first two components are the owner and the name is unlikely.

**What a hit's record keeps.** `recorded_paths` keeps each guessed path
that the per-path rules pass, as given; one they refuse (padded, a
control character, a `..`) is kept as the first truth path it names, or
left out when it names none. So a hit whose answer holds a path no
record can hold is still written, and its record gives a hit again on
every read (D3). A miss passed every per-path rule, so its record keeps
the paths as given. `Probe::new` applies the citation path rule to the
same form as step 6. A hit by step 3 keeps the entry that names the
truth (or the truth path in its place), so its record is a hit by step
3 again; a hit by step 5 named at most 5 paths, and a kept path or the
truth path in place of a refused one names no more, so its record is a
hit again too.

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
   A form outside the list that puts a path character right next to the
   truth path is a miss too, since only the repository's tree, which the
   rule does not have, tells it from a different file: the repository's
   `name` alone in front, a fork's `owner/name` without a URL, a URL
   whose ref holds `/`, a path relative to a folder of the repository
   (`../lib/sum.js` from `test/`). Forms with a space or punctuation
   next to the truth path are hits (step 5).
2. The probe cannot tell memory from information the ticket gives. A
   ticket that names the buggy file makes the case a hit and excludes it,
   which is what ADR-100 D3 and D8 intend for a leaky ticket; the counts
   per set show how many cases a model hit.

### D3. Records the program writes

`Cases` gets `write_probe(id, stamp, probe)`, and `Case` a field
`probes`, the records it wrote, beside `hidden.probes()`, the author's.
`RunBench` (ADR-100 D8) reads both: a hit of the round's model in either
makes a measured round's case `Contaminated`, and a control round reads
neither.

**The author's records are judged too.** An author's `[[probe]]` decides
a round and skips the program's probe of its model in the same way, so
`CaseText::assemble`, which every adapter's read runs, judges each one
against the current truth and upstream with the same rule: a record
with no paths (a model that guessed nothing) must be a miss
(`probe[i].hit`), any other must pass `judge_guess` (`probe[i].paths`)
and say what it gives (`probe[i].hit`). The author no longer judges
`hit` by eye (ADR-100 D8 said they did): an author's miss whose paths
name a truth path, as written or after the truth was edited, otherwise
lets the case count and keeps the probe from running (review run 1 of
#360 part 1). So `hit` is no value of its own any more: the `Cases`
suite's `edited-source-is-stale` no longer edits it alone (a read
refuses that case), and ADR-100's 96 list edits of its real case become
93 and the injected case's 22 become 21; the paths and the truth keep their edits, and the stamp still covers
`hit`. This amends ADR-100 D5 (a read also reads the written records,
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
written record of the same model, byte for byte, exists, unless that
record is a miss and the new one a hit; then `check_probe_record`.

**A hit replaces a miss.** A record is created only for a miss: a miss
never replaces a record. A hit replaces a miss of its model, so of two
runs of one model that overlap (a full run and an `only` run, or two
operators) whose answers differ, the record kept is a hit whenever one
of them saw one; first writer wins would keep the miss and let the case
count in every later round of that model (review run 1 of #360 part 1).
A hit over a hit is `AlreadyProbed` when the check sees it, and under a
race the later of two hits replaces the earlier, which says the same.
Replacing a hit or expiring a record is the operator's: they remove the
file. `NotBuilt` and `AlreadyProbed` carry no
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
(`O_EXCL`, 0600), is synced, then a miss is linked to its name
(`EEXIST` is `AlreadyProbed`) and a hit renamed over it (`rename`
replaces the name atomically, so a miss a racing writer linked after the
check is replaced), the temporary name removed, `probes/` synced, and the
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
`probe-is-create-only` (a miss over a miss, a miss over a hit and a hit
over a hit are `AlreadyProbed`), `probe-hit-replaces-a-miss`,
`probe-keeps-the-stamp`, `probe-needs-a-current-build` (unknown,
unbuilt, another stamp, an edit since the build) and
`probe-hit-is-judged-again` (through the port, stored raw by the
author, and the author's own records: a miss naming a truth path and a
hit with no paths).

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
   not; otherwise this case, which steps 1 and 2 have read, and every
   later one, which is not read, are `OverBudget` with no call;
4. the agent gets `guess_request(&case.visible)`; what the job reports is
   charged, a failed job's cost included, saturating;
5. `judge_guess` decides, against the truth and the upstream of the
   read in step 1: a refusal is a failed probe with no record (no path
   of it names a truth path, D2); a hit, with the paths
   `recorded_paths` keeps, or a miss is written through `write_probe`
   with that read's stamp.
   `AlreadyProbed`, `Stale` and `NotBuilt` from the write make the case
   `Unwritten { hit, why }`: the judgement is kept, so a hit the run saw
   is reported and never hidden behind a skip (review run 1 of #360
   part 1). After `AlreadyProbed` the kept record is a hit whenever this
   one was (D3); after `Stale` or `NotBuilt` the case has no record of
   the model, so the next run probes it again. Any other error ends the
   run.

The report keeps, per case, the outcome, the charge, the paths and the
transcript, for the operator only; `ProbeReport::render`, the one text
that may be published, prints counts: cases, written hits and misses,
unwritten hits and misses, failed jobs, refused guesses, each skip and
the total charged; each case counts once.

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

The same holds for a measured round's model (`Round::model`), which D8
compares with the records' byte for byte: a round labelled with an
alias matches no record and counts every contaminated case, with only
`not measured` per set to show it. Part 1 cannot refuse it: no syntax
tells an exact id from an alias (the API's own ids include undated ones,
and an alias such as `claude-sonnet-4-5` has the form of an id), and
only the job's usage report names the model a job ran under. Part 2
applies the rule to the round too: a measured round's model must be the
key the round's agent reports in its usage, as the probe job's must
(review run 1 of #360 part 1).

### D6. Part 2: the Claude Code job and the probes

`ClaudeCodeGuesser` (`boneli-agent-claude-code/src/guesser.rs`) is the
port on Claude Code, a fourth job kind, `guess_paths`, beside the
`Agent` port's and the environment job:

- **No repository.** The job starts from an empty workspace
  (`Start::Empty` in `pod_job.rs`): no `Git` call, no checkout, and the
  adapter holds no repository at all. The empty workspace is
  `boneli-workspace`'s encoding of no entries, the snapshot format of
  `boneli-git-cli` that `boneli-sandbox-linux` reads. The request file is
  `boneli-guess-request 1` with exactly `format`, `job` and `ticket`
  (`source`, `key`, `title`, `body`). The pod is the operator's own
  (`Pods::Own`), never a replica pod.
- **Read only.** `--tools Read` and `--allowedTools Read`: the model
  reads `request.json` and nothing else is offered; the ticket stays in
  the file, never in the prompt (ADR-053, D2).
- **The answer.** `--json-schema` `GUESS_SCHEMA`: an object with exactly
  `paths`, 1 to 5 strings of 1 to 1,023 characters (at most 4,092 bytes,
  so the schema implies the domain's byte bound). `guessed_paths` checks
  the object, the member, the types, the count and the bytes again,
  since the schema is claude's to enforce, not ours.
- **One entry, many paths** (D2, "The cap on a list in one entry").
  `guessed_paths` counts no runs: only the domain knows whether an
  entry names a truth path, and a count in the adapter, before the hit,
  failed the job of a model that answered a route path or three
  line-referenced paths, so the case it remembered kept counting
  (review run 1 of #360 part 2). The adapter fails the job only for an
  entry over 4,095 bytes, which the schema already excludes; the counts
  are D2's steps 2 and 4.
- **The exact id** (D5). The job fails unless its result's
  `modelUsage` has exactly one key, equal to the configured `--model`
  byte for byte. An alias such as `haiku` is reported under the id claude
  resolved it to, so a run under an alias fails every job and writes
  nothing (`case::probe::probe_on_the_fake_api` runs one on the pinned
  binary: under `--model haiku` claude 2.1.332 asked the fake API for
  `claude-haiku-5-5`, so the job failed on both `oci-acceptance` legs).
  A second key fails it too: after a refusal claude can go on under
  another model, and both models are then in `modelUsage`, so a check
  for one key among others would write the second model's answer as a
  record of the first (review run 1 of #360 part 2). The probe job
  also sets `CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK=1` and
  `CLAUDE_CODE_NO_MODEL_FALLBACK=1`, which the pinned build reads as
  its switches for the refusal fallback and for a model switch (a
  string search of the 2.1.332 binary: both are read through its truthy
  rule, which takes `1`), so such a job ends instead of switching; the
  key check stays, since a later build may switch in a way the switches
  do not cover. The guess also fails when it holds the credential or a
  playbook text (the redactor's scans, as the environment job's
  proposal).
- **One model per run.** `ContaminationAgent::model` is the exact id
  every job of the agent runs under, and `ProbeCases` refuses a run
  whose `ProbeRun::model` is not it, byte for byte, with
  `ProbeCasesError::AgentModel` before any read or job: a composition
  root that handed the run one model and the guesser another would write
  the guesser's answers as records of the run's model, and the key check
  above would pass on the guesser's (review run 1 of #360 part 2).

**The round** (D5, review run 1 of #360 part 1). `CaseRig` gets
`reported_models`, the model keys the rig's agent reported in its usage
(no default: every rig answers, an empty list where its agent reports
none). After a case's run in a measured round, `RunBench` refuses a
non-empty list that lacks the round's model with
`RunBenchError::UnreportedModel` (operator side): a round labelled
with an alias ends at its first case instead of matching no record and
counting every contaminated case. The case's run is spent first, since
only the run tells the model; a control or a scripted agent reports
none and passes. The program's rig (`boneli_cli::rigs::CliRig`, ADR-119)
gets its agent from `RigAgents`; the build's agent and the controls run
no model, and the measured agent of `boneli bench` reports the ids of its
case's jobs (ADR-119, D8). The rule is pinned by the replay corpus
(`a_measured_round_names_a_model_its_agent_reports`, whose rig reports
its agent's models and refuses an alias round), by
`bench::tests::alias_model_stops_the_round` and by the last scripted
round of `bench::dry_run_scores_and_controls`. A Claude Code agent
must make `reported_models` return the `modelUsage` keys of that
case's jobs, never an empty list: an empty list passes, so a rig that
answered with none would turn the rule off without a sign. So
`RigAgents::agent` returns a `RigAgent`, an `Agent` with
`reported_models` of its own, which `CliRig` returns: an agent wired
into the program's rig cannot leave the requirement out without the
compiler refusing it.

**The probes.** `case::probe::probe_on_the_fake_api` (sandbox target, in
`oci-acceptance`) runs `ProbeCases` with the guesser on the pinned
claude and the fake Messages API over three built cases: a hit, a miss
and a refused guess, the records read back with the stamps unchanged,
the request file and the first request free of every hidden value, the
tools `Read` and claude's structured output only, the schema as sent,
the exact id in every request and in `modelUsage`, an alias run that
fails with its cost, and a measured `RunBench` round over the records.
`bench::probe_cases` (claude-code target, by hand) probes the
operator's set with the operator's playbook, model and caps and prints
enums and numbers only; `bench::probe_live` probes one synthetic case
with a neutral placeholder playbook in the repository under caps of
100,000 µUSD; their rules (`bench::probe_inputs::`) run in every
`cargo test`.

The numbers. **`--max-turns 4`**: reading the request and answering
took claude 3 turns on the fake API (`num_turns` 3 for every job of
`case::probe::probe_on_the_fake_api`, on both legs), and the fourth
keeps room for claude's own retry after an answer that misses the
schema, which at 3 would end the job as `error_max_turns`, a failed
probe that writes nothing. **600 s per job**: the live jobs' wall
limit (`docs/agent-claude-code.md`, "What bounds it"); a probe job makes
at most 4 main-loop requests, and claude's backoff when the API answers
`529` took about 3 minutes for one request on the fake (T11), so 600 s
holds the turns and one such backoff; a job past it is killed and is a
failed probe. **100,000 µUSD**, the live probe's job and set cap: two
orders of magnitude over ADR-053's measured three-turn haiku triage
(670 to 1,149 µUSD), a job of about the probe's turns, so the cap stops
a runaway job and never an ordinary one; the live probe has one case,
so its set cap is its job cap.

The live probe (`bench::probe_live`, 2026-12-23, on the real API with
the pinned claude 2.1.332 under `--model claude-haiku-5-5`, the id
claude resolves `haiku` to). One case, a miss, as it should be for a
synthetic case written at run time that no model can have seen; its
record (model `claude-haiku-5-5`, probed on 2026-12-23, 3 paths, `hit`
false) read back in `Case::probes` with the stamp unchanged. The job
exited 0 with its cost known: **3 turns** of the 4 that `--max-turns`
allows, and **993 µUSD**, inside ADR-053's 670 to 1,149 and about a
hundredth of the 100,000 cap. Its `modelUsage` held the configured id
alone (an id with no date), so on the real API too an exact id passes
the exact-id check. Egress: `api.anthropic.com:443` allowed 3 times,
none refused. The job took 3.8 s, the test 113 s, of which 100.4 s
were the cold pull of `node:22`.

## Consequences

- A case can be probed without a rebuild and without losing its
  calibrations; a probe of a new model adds a file and touches nothing
  else.
- A changed truth makes a stale record refuse the case's read until the
  operator removes it: a run fails loudly instead of counting a wrong
  judgement.
- `Case` has a new field, `Cases` a new call and `CasesError` two
  variants; every adapter and wrapper in the workspace implements them.
- An author's `[[probe]]` whose `hit` its paths do not give now refuses
  the case's read (D3); `probes` is a reserved file name of a case
  directory, so `[replica] file = "probes"` is refused at its key.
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
- **Refuse every written form, or a truth path in a form the rule does
  not read** (review run 1 of #360 part 1 suggested it as one fix; part
  1's first fix round refused the second as `Unclear`). A refusal writes
  no record, so the case stays unprobed and counts in every round until
  a later answer is clean: it fails open. Rejected: both are hits (D2
  steps 3 and 5).
- **Record a refusal as its own outcome that excludes the case.** It
  would need a record no read can judge again and a second meaning for
  a record in `RunBench`; a hit with the paths a record holds says the
  same with the one rule. Rejected.
- **First writer wins for every record.** A racing miss would keep a
  hit out, and the case would count. Rejected for D3's hit-replaces-miss.

## Accept when

Part 2's live probe (`bench::probe_live`) on the real API writes a record
through `TomlCases::write_probe` that reads back in `Case::probes`, with
its cost printed and every egress record the API host, and its numbers
are added here.

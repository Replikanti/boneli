# ADR-090: Cal.diy's jsdom refuses animation frames after close

- Status: accepted (2026-12-17, with #259: 306 full Cal.diy unit runs,
  0 hits; see Record)
- Date: 2026-12-16

Amends ADR-058 D10 (Cal.diy's prepare steps go from 4 to 5: the fifth
patches the installed jsdom) and ADR-071 D3 (on Cal.diy the rejection
probe gets a third case, a frame callback that throws while the window is
open). Both are accepted and stay as written; this ADR is the record of
the two changes.

#259. Full unit runs of Cal.diy end with exit 1 now and then while every
case passes, from an error that jsdom 22.0.0 throws from its own
animation-frame timer after the test file's window was torn down. This
ADR records why no test file is excluded for it, the step that removes
it from the sealed dependencies, what stays caught, and the evidence the
change is accepted on.

## Context

`replicas/cal-diy.toml` runs Cal.diy's vitest suites at commit
`ae027bb7` in the `jsdom` environment (`vitest.config.mts`), each test
file in a process of its own (`pool: "forks"` with vitest's default
isolation). No failure is tolerated (ADR-058 D7): a suite that exits 1
while its report holds no failed case is `NoReport`.

**The error.** Every printed hit is the same block: an uncaught
`TypeError: Cannot read properties of null (reading '_location')` at
`Window.get location` (`Window.js:392:79`), called from
`runAnimationFrameCallbacks` (`638:47`), called from a Node timer
(`614:11`). These are jsdom 22.0.0's lines exactly; Cal.diy's lockfile
holds jsdom 22.0.0 (from `@calcom/web`, hoisted to `node_modules/jsdom`,
which vitest's `import("jsdom")` resolves) and 25.0.1 (nested under
`lingo.dev`), whose lines differ.

**The mechanism** (read in jsdom 22.0.0's source, reproduced on Node
22.22.2). `requestAnimationFrame` starts a Node `setInterval` when the
count of pending callbacks becomes 1. `close()` deletes
`window._document` and stops the current interval, but
`requestAnimationFrame` has no check for a closed window, so a frame
requested after `close()` starts a new interval. When that frame's
callback throws, the `catch` reports the exception with
`window.location.href`, and `get location` reads `_location` of the
deleted document: the TypeError above, thrown from a timer, uncaught. It
replaces the callback's own error, so no log names the callback. A
script against jsdom 22.0.0 from npm gives:

| Case | Result |
| --- | --- |
| A frame requested after `close()`, its callback throws | 1 uncaught `_location` TypeError, the three frames above |
| A throwing frame pending at `close()` | nothing |
| A throwing frame on an open window | the window's `error` event, which vitest's jsdom environment turns into an unhandled error (`catchWindowErrors`, vitest 4.1.8) |

**Upstream.** jsdom 31.0.0 (2026-11-05) returns 0 from
`requestAnimationFrame` once the document is gone and clears pending
callbacks at close. 26.1.0 to 30.0.0 have no such check (tarballs read).

**Measured** (#259's re-open comment, every Cal.diy job of
`replica-acceptance` and `pod-order` from 2026-12-09 to 2026-12-16; 95 %
Wilson intervals):

| Runs | Hits | Rate |
| --- | --- | --- |
| Full unit runs without the exclusions (unjudged; runs 48462022045, 48638283037, 49468705848, 49573703854) | 4 of 214 | 1.87 % (0.73-4.71 %) |
| `pod-order` baselines with exit 1 and a clean report (the harness printed no block) | 11 of 1,106 | 0.99 % (0.56-1.77 %) |
| Judged baselines | 0 of 214 | 0 % |
| Pooled | 15 of 1,534 | 0.98 % (0.59-1.61 %) |

Both legs have it. Before #259 was first closed, 2 of 143 full unit runs
(48149736999, 48193913753).

**The named files.** vitest names the file whose worker was running
(`VITEST_TEST_PATH = worker.filepath`). With one process per file and
no reuse unless `isolate` is off (read in vitest 4.1.8's dist), the
named file is the one whose own process threw, between its
environment's teardown and the process's stop, not a neighbour. Four
files have been named: `packages/ui/components/editor/Editor.test.tsx`
(twice, once without text), `apps/web/modules/users/views/users-public-view.test.tsx`
(twice), `apps/web/components/dialog/__tests__/EditLocationDialog.test.tsx`
and `packages/ui/components/editor/plugins/AddVariablesDropdown.test.tsx`.

**The call site is not found.** react-dom 19.2.4's client builds request
no frame; `resize-observer-polyfill` 1.5.1, which Cal.diy's
`setupVitest.ts` installs as `ResizeObserver` for every file, requests a
frame from a Node `setTimeout` 20 ms after a DOM change, a route that
outlives teardown, but nothing in its callback was found to throw; the
embed code the user page imports returns early in a top window; none of
the four files requests a frame itself.

## Decision

### D1. No exclusion

No test file is excluded for this error. Each named file is an
occurrence of its own (Context, the named files), and four different
files have been named, so the cause is code they share, and an exclusion
of any of them has no evidence that it removes the failure (ADR-058 D5).
The rule in `replicas/cal-diy.toml` that asked for an exclusion when a
file was named again is replaced by D5.

### D2. The step: jsdom 31.0.0's guard in the sealed jsdom 22.0.0

Cal.diy's fifth prepare step, after the `.vite-temp` link, inserts into
the hoisted `node_modules/jsdom/lib/jsdom/browser/Window.js`, right after
the first line of `requestAnimationFrame`'s body (the callback's
conversion):

```js
      if (window._document === undefined) {
        return 0;
      }
```

which is jsdom 31.0.0's behaviour: no frame on a window whose document is
gone, handle 0. Only this guard is backported. jsdom 31.0.0 also clears
the pending callbacks in `stopAllTimers` at close; the step does not, so
a frame callback that closes the window leaves the other frames of the
same tick to run on the closed window, and a throwing one gives the same
`_location` error (reproduced on the patched copy at review, #259). No
such route was found in Cal.diy: vitest's teardown calls `close()`
outside any frame, and Cal.diy's four `window.close()` calls (three app
`Setup.tsx`, `bookings-single-view.tsx`) do not run from a frame. The
clearing stays out because the proof of D4 ran on exactly this step;
D5 names the route. The step runs in the Prepare pod after the install, so
the patched file is sealed with `node_modules` and every run pod gets it.

It fails closed: `/bin/sh -c` with `set -eu` and `PATH=/usr/bin:/bin`,
and the prepare fails with nothing sealed unless

- `node_modules/jsdom/package.json` holds the line `  "version":
  "22.0.0",` (an exact line, so another field or a nested object holding
  the string does not count);
- the anchor line `    this.requestAnimationFrame = function (callback) {`
  is there exactly once (exact line: no trailing blank, tab or no-break
  space), directly followed by the conversion line;
- the guard line is not there yet, and is there exactly once afterwards.

The new file is written next to the old one and moved over it, so the
step changes one directory entry and never an inode that a hard link
elsewhere in the tree shares (`hardlinks-local`): such a copy keeps
jsdom's own text, and the probe of D3 checks that vitest resolves the
patched one. A pin with another jsdom
fails this step: it is dropped or redone with that pin, never passed.

Why a patch and not jsdom 31: the lockfile is Cal.diy's, the replica
installs it `--immutable`, and 31.0.0 also changes CSS and parsing, which
would change what the suites test. Why only the frame request and not
also the `catch`: with the guard the callback never runs on a dead
window; patching only the report would still run it there.

### D3. What stays caught, and the pod probes

Frames on an open window are unchanged, so a callback that throws while
a test runs still fails the run. Two probes run in `replica::cal_diy`'s
main pod on every run, both legs:

- **The frame probe** (`Checks::frame_probe`), before the rejection
  probe, `node -e` in the app container:
  - on the sealed jsdom: a frame requested after `close()` with a
    throwing callback gives handle 0 and no uncaught error in 200 ms; a
    throwing frame pending at `close()` gives none; a throwing frame on an
    open window gives exactly one `error` event with the probe's message
    and no uncaught error;
  - `require.resolve("jsdom")` from `node_modules/vitest/dist` is the
    patched file's package, so vitest loads the patched copy;
  - a control: the package copied to `/tmp`, the three guard lines
    removed (exactly once, or the probe fails), the first case again:
    exactly one uncaught `_location` TypeError whose stack names
    `runAnimationFrameCallbacks` and `get location`. So the pod's own
    jsdom reproduces the error without the guard and the probe is not
    vacuous. The copy is removed afterwards.
- **The rejection probe** (ADR-071 D3) gets a third case on Cal.diy: a
  frame whose callback throws `boneli probe: animation frame` while the
  window is open, then a 100 ms wait, about six frames at 60 Hz. The
  probe now requires three passed cases, `NoReport` with "disagree", and
  each of the three probe errors in the printed lines (at most 40, was
  20). So a frame error during a test still fails a baseline under the
  guard.

### D4. The proof before acceptance

At least **305 full Cal.diy unit runs on the PR's head with no hit**,
where a hit is an unhandled-error block that holds `reading '_location'`
with `runAnimationFrameCallbacks`, or, in a `pod-order` baseline, the
same exit and report shape. Only runs that ended with an exit status
count; port errors and timeouts do not.

- 305 is the smallest N with (1 − 15/1,534)^N ≤ 0.05: (0.990222)^305 =
  0.0499, against 0.0524 at 300. At N = 305, no hit while nothing changed
  has probability 0.047 at the `pod-order` rate (11/1,106) and 0.003 at
  the unjudged rate (4/214).
- 280 of them come from one full `pod-order` dispatch of the two Cal.diy
  cells (5 shards × 28 cycles × 2 legs, one B baseline per cycle, the
  warm-up included). Each `replica-acceptance` run on the PR adds 4 (the
  judged baseline and the run without the exclusions, on 2 legs), each
  `pod-order` smoke 6 (3 cycles × 2 legs).
- 280 alone would leave 6.4 % at the pooled rate; the deterministic pod
  probe alone shows the mechanism, not that no second route exists.

### D5. The re-open rule

`#259` is re-opened when any full unit run (a judged baseline, the run
without the exclusions, or a `pod-order` baseline) prints an
unhandled-error block that holds `reading '_location'` together with
`runAnimationFrameCallbacks`. Expected after the guard: none. A hit means
the guard missed a route: vitest resolved another jsdom, the frame
came from a window the guard does not see, or a frame callback closed
the window while other frames of its tick were pending (D2: the clearing
at close is not backported; the remedy is to backport it). A block with another error
after teardown (jsdom's `queueMicrotask` report, a `ReferenceError` from
a timer) is a new issue. No exclusion follows from a block unless it
names one file and that file's run on its own reproduces the error.

`pod-order` prints a failed suite command's unhandled-error block above
its pod line since this change (`quiet_block` in
`tests/replica/unhandled.rs` of `boneli-acceptance`: CSI escapes
stripped, stderr first, at most 40 lines from the first `Unhandled
Errors` line, as `WITHOUT_EXCLUSIONS` prints it), so its voids can be
told apart.

## Consequences

- Full unit runs of Cal.diy no longer end on this error, on either leg,
  in a judged baseline, a gate pod or `pod-order`.
- **Negative:** the pod's dependency tree differs from Cal.diy's lockfile
  in one file, three lines. A fix that depends on a frame after teardown
  behaves as under jsdom 31.0.0 in the replica and as under 22.0.0 in
  Cal.diy's own CI. The probe shows the guard acts only after `close()`.
- **Negative:** the Cal.diy code that schedules a frame after teardown
  stays unnamed, and that callback's own error stays invisible, as it is
  today (jsdom's TypeError replaced it). Naming it would need the patch
  to log each dropped frame's stack; that was left out (#259 STOP 1).
- **Negative:** the backport is the request guard of jsdom 31.0.0, not
  its clearing of pending frames at close (D2). A Cal.diy test that
  closes the window from inside a frame would still hit the error; none
  was found.
- An agent-written configuration could patch a dependency in a prepare
  step too. That is no new power: a configuration's steps already run
  any command in the Prepare pod, and what it does to the verdict is
  judged as before (ADR-058 D5).
- `pod-order` and the env builder's Cal.diy rows load the shipped
  configuration, so they run on the patched jsdom too.
- The frame probe adds three `node` runs and a copy of jsdom under the
  pod's `/tmp` to each `replica::cal_diy` run (estimated at a few
  seconds; the PR's runs print it as `frame probe`); the rejection probe
  one case of 100 ms.

## Alternatives considered

- **Exclude the named files**: no file is named twice by a cause of its
  own, and four files share it (D1).
- **`pretendToBeVisual: false`**: no route the replica can take
  (`vitest.config.mts` is a runner path, ADR-065 D2, and vitest 4.1.8 has
  no command-line flag for `environmentOptions`), and it would remove
  `requestAnimationFrame` from every test.
- **A `NODE_OPTIONS` preload that monkeypatches jsdom**: more moving
  parts, in every Node process of the suite, and a preload is a runner
  input of its own.
- **Patch only the `catch`**: the callback would still run on a dead
  window (D2).
- **A retry or `--dangerouslyIgnoreUnhandledErrors`**: tolerates a
  failure, which ADR-058 D5 and D7 refuse.
- **jsdom 31**: the lockfile is Cal.diy's, and 31.0.0 changes more than
  this check (D2).

## Accept when

The proof of D4 holds on the PR's head: at least 305 full Cal.diy unit
runs that ended with an exit status, 0 hits, with the run ids recorded in
the PR; and `replica::cal_diy` on both legs shows the fifth prepare step,
the frame probe and the three-case rejection probe passing.

## Record

Accepted on 306 full Cal.diy unit runs that ended with an exit status, 0
hits of `reading '_location'` with `runAnimationFrameCallbacks`:

| Run | Commit | Full unit runs | Hits |
| --- | --- | --- | --- |
| `pod-order` 49871573948 (size full, Cal.diy cells only) | a9a96292 | 280 baselines (140 per leg) | 0 |
| `replica-acceptance` 49871571720 + `pod-order` smoke 49871571569 | a9a96292 | 4 + 6 | 0 |
| `replica-acceptance` 49892541093 + `pod-order` smoke 49892540951 (attempts 1 and 2) | head | 4 + 6 + 6 | 0 |

The fifth prepare step is byte for byte the same on a9a96292 and on the
head: the commits between them change comments and rebase onto main.
Both `replica::cal_diy` legs of 49892541093 show the step, the frame
probe (the control copy throwing the `_location` error, the patched one
not) and the three-case rejection probe passing. One of the 280
baselines (arm64, shard s1, cycle 4) was not green and printed no
unhandled-error block, so it ended on a failed case, not on this error;
`pod-order` does not name the case.


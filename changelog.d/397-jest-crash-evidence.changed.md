- Env builder, jest guard proof (#397, ADR-105): the crash plant of pod
  P3 dies by an uncaught error after it removed every `exit` and
  `uncaughtException` listener, not by `process.reallyExit(1)`. It dies
  after the first global `beforeAll`, by Node's own code, so a setup
  file that replaces `reallyExit` from a file's load on no longer hides
  it from a guard that hands a crashed file back to jest-worker. Known
  limit 4 of ADR-105 stays open: setup code that controls a method the
  plant calls or a hook Node runs before it exits still hides the
  crash, for example a no-op `removeAllListeners` with an `exit`
  handler, or the real `reallyExit` called with 0 from an
  `uncaughtExceptionMonitor` listener, a replaced `nextTick` or `emit`,
  or a `setUncaughtExceptionCaptureCallback`.
  J11 takes only a crash's evidence in R3, R6 and R10: the file run must
  report the file's own failure, the suite run the other guard cases
  each once with their answers, the run by name the file's failure
  alone; a crash case reported failed or errored, and a run that left
  no report, are refused as `guard_crash`. Three rows of the jest
  fixture pin it: jest in band started by a parent that exits 2 when
  jest left no report, jest in band behind a process proxy with a
  `send`, and `reallyExit` replaced from the file's load to the first
  `beforeAll`. `JEST` is still not offered to the agent.

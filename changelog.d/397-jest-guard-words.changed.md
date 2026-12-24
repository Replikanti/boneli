- Env builder, jest guard proof (#397, ADR-105 D8): J11 takes the
  guard's own words for every armed run of pod P3, not the run's death.
  The crash runs R3, R6 and R10 need the guard's sentence `the jest
  worker running this file exited with code 1` in the crash file's
  failure, with the plant's code and none other; the idle and restart
  runs R4, R7 and R11 need the guard's line for a worker that exited
  while it held no test file, the late runs R5, R8 and R12 its line for
  a worker force-exited at the end, each in a run that left no report.
  A setup that recodes a death, by any means, makes jest-worker take
  another path with other words and is refused; this closes known limit
  4 as it stood, which now names only a configuration that writes the
  guard's words itself (known limit 1). The idle and restart plants
  reject at jest's end message, so a loaded host no longer turns their
  answer into rule (4)'s. `ReplicaError::NoReport` carries the tail of
  the command's output and `ReplicaError::Selection` the runner's
  failures of the file, outside their detail; the build log is v5
  (`exits` on planted runs, the run `GuardStopped`), and v4 logs are
  refused. Twenty-one rows of the jest fixture pin it, and its in-band
  rows wait 20 s, not 60. `JEST` is still not offered to the agent.

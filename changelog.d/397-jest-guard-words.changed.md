- Env builder, jest guard proof (#397, ADR-105 D8): J11 takes the
  guard's own words for every armed run of pod P3, not the run's death.
  The crash runs R3, R6 and R10 need the guard's sentence `the jest
  worker running this file exited with code N` in the crash file's
  failure, N the code the plant died with in that run and none other:
  1, Node's own, in R3, and in R6 and R10 a code the runner draws for
  each run apart from 15 to 125 (the build's id, the attempt and the
  run pick it, so the log needs no field for it), codes that neither
  Node, the shell nor a signal gives; it plants each in the crash
  plant's token of its run, so a guard that hands a file back for code
  1 and one that keeps rule (3a) for code 1 alone are both refused.
  The draw runs the hash through MurmurHash3's finalizer `fmix64`
  first, so R10's code no longer follows R6's. No run draws 2 to 14 or
  126 to 255 but 137 and 143, after each of which jest-worker runs a
  file again too, so a guard that hands a file back for those codes
  alone gets `Ready` on every attempt (ADR-105 known limit 4). Further,
  the idle and restart runs R4, R7 and R11 need the guard's line for a
  worker that exited while it held no test file, the late runs R5, R8
  and R12 its line for a worker force-exited at the end, each in a run
  that left no report.
  A setup that recodes a death, by any means, makes jest-worker take
  another path with other words and is refused; this closes known limit
  4 as it stood, which now names a configuration that writes the
  guard's words itself (known limit 1) and the codes no run draws. The idle and restart plants
  reject at jest's end message, so a loaded host no longer turns their
  answer into rule (4)'s. `ReplicaError::NoReport` carries the tail of
  the command's output and `ReplicaError::Selection` the runner's
  failures of the file, outside their detail; the build log is v5
  (`exits` on planted runs, the run `GuardStopped`), and v4 logs are
  refused. Twenty-three rows of the jest fixture pin it, the two code-1 guards among them, and its in-band
  rows wait 20 s, not 60. `JEST` is still not offered to the agent.

- The root cause job is told what a citation is, and a citation of the
  run's own reproduction test is handed back to it (#455, ADR-128). The
  schema of its answer says that a citation names a file as it is at the
  base commit, needs at least one, and excludes the path of the test the
  run wrote, so Claude Code refuses such an answer in the pod and the agent
  corrects it in the same session, at the cost of a turn; after 5 refused
  answers the job fails. Before, one citation of the test beside correct
  ones ended the run at the citation gate. The gate itself does not change.
  Benchmark rounds from before and after this change are not comparable for
  the root cause job.

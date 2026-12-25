- Sandbox: a pod killed because memory ran out above it, at a limit of the
  runner or an outer cgroup or on the host itself, is reported as the
  host's failure. The pod's checks called every OOM kill the pod's memory
  limit and the workload's. They now read the pod's own `oom` count after
  the kills, and a kill is the workload's only where that count is above 0
  (ADR-132, #460).

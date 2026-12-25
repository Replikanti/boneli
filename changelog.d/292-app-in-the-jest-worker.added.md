- Replica format, jest guard (#292, part 3 of 4, ADR-077 D4): a suite
  whose tests need a running server can start it inside jest's worker. With
  `BONELI_APP_WORKER = "1"` in the suite's environment the guard gives that
  worker 10 s to close the server and end, where jest force-exits it after
  500 ms and the run fails; a worker still there after 10 s fails the run
  as before. A suite without the variable is judged as it was. The guard
  in `replicas/twenty.toml` is the changed one; its unit suite does not
  set the variable.

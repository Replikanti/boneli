- `boneli bench --config <file> --cases <dir> --round <file> --out <dir>
  [--dry-run]` (#359 part 3, ADR-119 accepted): runs a round of the
  benchmark over a built case set. The oracle round calibrates, the worst
  case of the calibrated cases is held to the round file's
  `max_round_cost_micro_usd` before the first paid job, the decoy and
  questions controls must hold, and then the agent is measured on the one
  model the file names. `--dry-run` ends before the paid round and needs no
  token. Standard output names no case; the case ids, the texts and one run
  store per agent go to a new private `round-<n>` in `--out`.

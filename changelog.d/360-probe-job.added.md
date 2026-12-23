- The contamination probe, part 2 (#360, ADR-115 D6, still proposed
  until the live probe runs): `ClaudeCodeGuesser`, the
  `ContaminationAgent` port on Claude Code, a `guess_paths` job in its
  own pod with an empty workspace (`Start::Empty`, no `Git` call), the
  `Read` tool alone, the request `boneli-guess-request 1` (the ticket
  only) and the answer `GUESS_SCHEMA` (1 to 5 strings of 1 to 1,023
  characters), `--max-turns 4`; `guessed_paths` fails the job on an
  entry over 4,095 bytes; `judge_guess` counts a list in one entry
  toward the cap of 5 by its runs of path characters that hold a `/`
  or a `.`, so a word or a line number beside a path is none
  (`boneli_domain::guess_path_runs`), after it looks for an entry that
  names a truth path, and counts a held truth path as one, so a list no
  longer gets around the cap and a route path such as
  `app/[locale]/(dashboard)/page.tsx` or a line-referenced answer is
  still a hit; the job fails unless claude's `modelUsage` names the
  configured `--model` exactly and no other model, and it sets
  `CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK` and
  `CLAUDE_CODE_NO_MODEL_FALLBACK`; `ContaminationAgent::model` and
  `ProbeCasesError::AgentModel` refuse a run whose model is not the
  agent's before any job; a measured `RunBench` round refuses an agent
  whose reported models lack the round's model
  (`CaseRig::reported_models`, `RunBenchError::UnreportedModel`), so an
  alias ends the round, and every agent of the program's rig is a
  `boneli_cli::rigs::RigAgent` that reports its models, so a model
  agent cannot leave them out; `case::probe::probe_on_the_fake_api` in
  `oci-acceptance`; the by-hand
  `bench::probe_cases` and `bench::probe_live` with their rules in
  `bench::probe_inputs::`. `docs/cases.md`, "Probing a case set by
  hand".

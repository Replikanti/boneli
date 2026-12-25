- A replica suite can declare the test files its baseline runs, as
  `baseline_files` (part of #292): 1 to 512 sorted paths that route to the
  suite, at most 65,536 bytes together, instead of `exclude_amd64` and
  `exclude_arm64`. The gates run the same files before and after a fix, and
  the baseline is green only when every case is of a listed file and each
  listed file has a passed case. A single reproduction may still be any file
  of the suite. A configuration an agent wrote cannot declare the key.
- The pull request and the summary of `boneli debug` (`baseline_scope`) say
  how many of a suite's test files such a baseline ran, and that a test
  outside them was not compared. Without the key both are as before.

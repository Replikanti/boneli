- `boneli-domain` (#69, ADR-124): the patch policy refuses a fix that
  disables Python tests: a skip or expected-failure marker of pytest,
  unittest or Django added in any `.py` file (compared in the NFKC form
  Python gives identifiers), a deleted test file, fewer test functions or
  classes, a class that loses its `Test` base, and any change of pytest's
  configuration (`conftest.py`, `pytest.ini`, a `pyproject.toml`, `tox.ini`
  or `setup.cfg` with a pytest section). A `.py` file in another encoding
  than UTF-8 and a `.vue` or `.svelte` file with Vitest's in-source tests
  are refused as unreadable. Of 864 merged fixes of three Python projects
  this refuses 19, 15 of them new.
- `boneli-store-fs` (#69, ADR-124): the run log holds the two new reasons,
  `PyMarker` and `UnreadableTests`, within format 6; an older reader
  refuses a log with one.

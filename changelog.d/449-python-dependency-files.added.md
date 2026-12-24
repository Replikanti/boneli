- Patch policy (#449, ADR-130): a fix that changes a file Python's
  installers read is refused as `Forbidden(PythonDependencies)`: manifests
  (`pyproject.toml`, `setup.py`, `setup.cfg`, `tox.ini`, `Pipfile`,
  `environment.yml` and others), lockfiles, requirements and constraints
  lists, everything of that kind in a `requirements` directory, and the
  configuration of pip, uv, Poetry and PDM. `pyproject.toml`, `setup.cfg`
  and `tox.ini` are refused whole, whatever setting changes. Links at such a
  path or into one are refused as for the other forbidden paths.
- `boneli-store-fs` (#449, ADR-130): the run log holds the new class within
  format 6; an older reader refuses a log with it.

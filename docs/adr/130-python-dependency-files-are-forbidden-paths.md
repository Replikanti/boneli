# ADR-130: Python dependency files are forbidden paths

- Status: accepted
- Date: 2026-12-24

Adds a seventh class to ADR-013 D4 (forbidden paths) and its links (D6),
and a class name to the run log's format 6. Closes known limit 9 of
ADR-124. ADR-013 stays unchanged.

## Context

Issue #449. ADR-013 refuses a fix that edits the dependency files of
JavaScript, for two reasons: the verify pod has no network and runs on the
base's prepare layer, so the change is never tested, and these files can
redirect a registry or run code at install. Python's files are the same case
and were left out: until the pull request of this ADR, a fix could edit
`requirements.txt`, `uv.lock`, `setup.py` or `pyproject.toml` and pass, except
for the configuration files with a pytest section (ADR-124 D5). The pull
request's CI would then install what the fix asked for, with whatever secrets
that CI has, and nothing had tested it.

The three decisions with a price, D4 (whole files), D6 (now) and the limit to
Python (known limit 5), were settled at STOP 1 of #449.

## Decision

### D1. The criterion

A file is in when pip, setuptools, uv, Poetry, PDM, Pipenv, Hatch, tox, conda
or Pixi reads it, by its name or by convention, to learn what to install, from
where, or what to run while installing. A criterion and not a list of bad
names, so that the next file can be decided without a new argument. A tool
that is not named here is known limit 3.

### D2. The set

`ForbiddenClass::PythonDependencies`, decided by the path alone, on the folded
last component (ADR-013 D4), in any directory, for every kind of change:

| Files | Why in |
|---|---|
| `pyproject.toml` | dependencies, the build backend, and the settings of uv, Poetry, PDM, Hatch, tox and Pixi, indexes and sources included |
| `setup.py` | setuptools runs it at install |
| `setup.cfg` | setuptools: `install_requires`, `setup_requires`; tox reads it too |
| `hatch_build.py` | Hatchling runs it while building, as a build hook or a metadata hook, and it can add dependencies |
| `pdm_build.py` | pdm-backend runs it while building, and it can add dependencies |
| `toxfile.py`, `☣.py` | tox loads either as a plugin next to its configuration, and it can change the `deps` of an environment |
| `tox.ini`, `tox.toml` | tox: `deps` of an environment, and the commands it runs |
| `hatch.toml` | Hatch: `dependencies` of an environment, build hooks |
| `Pipfile` | Pipenv's manifest, with its sources |
| `pixi.toml`, `mojoproject.toml` | Pixi's own manifest under its two names, with its channels and package indexes |
| `.pixi/config.toml` | Pixi's settings of one project: mirrors, channels, the certificate check |
| `environment.yml`, `environment.yaml`, and the same with a part between that begins with `-`, `_` or `.` | conda's manifest, with its channels, and its conventional variants as `environment-dev.yml` |
| `conda.yaml`, `conda.yml` | the same manifest under its other usual name, given to `conda env create -f` |
| `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `pixi.lock` | lockfiles: the versions, addresses and hashes that are installed |
| `pylock.toml`, `pylock.*.toml` | the lockfile format all tools share, whose specification fixes these names |
| `*conda-lock.yml` | conda-lock's output, whose documentation names `conda-lock.yml` and `superspecial.conda-lock.yml` |
| `conda-*.lock`, `conda-*.lock.yml` | conda-lock's rendered lockfiles of one platform, by default `conda-{platform}.lock` and `conda-{platform}.lock.yml` |
| `*.py.lock` | uv's lockfile of one script (`example.py.lock`) |
| `uv.toml` | uv: index addresses, hosts whose certificate is not checked, source builds |
| `poetry.toml` | Poetry: whether a package is built from source, which runs its code |
| `pdm.toml`, `.pdm.toml` | PDM: the index address and its certificate check; the dotted name is the older one, which PDM's newest version no longer reads |
| `pip.conf`, `pip.ini` | pip: `index-url`, `trusted-host`; read from a virtual environment's root or where `PIP_CONFIG_FILE` points |
| `.condarc`, `condarc` | conda: channels and the certificate check; read, as `pip.conf`, from an environment's root or where `CONDARC` points |
| a name with `requirement` or `constraints` in it that ends in `.txt`, `.in`, `.lock` or `.pip` | pip takes any name after `-r` and `-c`, and these are the conventional ones; `.in` is the source pip-tools and uv compile, `.pip` an older spelling |
| the same four endings beneath a directory named `requirements`, `requirements-*`, `requirements.d` or `constraints`, at any depth | `requirements/base.txt`. Read the Docs has `requirements/pip.txt` and `requirements/docs.in`, whose names alone say nothing |

Each row was checked on 2026-12-24 against the documentation or the source of
the tool it names; no entry had to go.

*How wide the patterns are.* Each is the narrowest that holds the spellings in
use, by GitHub's code search (approximate, 2026-12-24) and the 83,205 files of
D8's trees:

- `requirement` without the `s`: `requirement.txt` has about 42,800 files,
  more than `pixi.toml` (19,000). It replaces `requirements` in the pattern and
  matches no further file of the trees.
- `environment-dev.yml` 597 files, `environment_dev.yml` 185,
  `environment.dev.yml` 73; 98 % of the three hold the word `dependencies`.
  `environment-prod.yml` is weaker, 15 of 25. A word in front
  (`dev-environment.yml`) stays out. No file of the trees matches.
- `conda.yaml` about 118,300 files, 118,000 of them with the word
  `dependencies`; `conda.yml` 8,800, of which 5,800 (2026-12-25). The search
  also counts names that end in these, as `radioconda.yaml`, which the set does
  not take: of the first 100 results 97 have exactly the name `conda.yaml`. Of
  the first 100 for `conda.yml` without the word, 10 have exactly that name. No
  file of the trees has either name.
- `requirements-dev/` 104 `.txt` files, `requirements.d/` 160. The other
  directory names with the word in them stay out, `requirements_parser/` for
  one: a Python package's name can hold an underscore, but neither a hyphen nor
  a dot. No directory of the trees has such a name;
  `tools/deploy-requirements/` there holds no dependency list and does not
  match.
- `constraints/` 2,440 `.txt` files. Of the first 100, two are no version
  lists: a `CMakeLists.txt` and a logic formula. The other 98 were judged by
  their names. No directory of the trees has the name.

The endings keep `service_requirements.py` and `requirements/README.md` out.
The class comes last in matching order, so every path that had a class before
keeps it: `.github/requirements.txt` stays `Ci`. The order also decides which
class a change takes when links of two classes reach it.

### D3. Out, with the reason

- `MANIFEST.in`: which files a source archive holds, no package.
- `.python-version`, `runtime.txt`: which interpreter. ADR-013 leaves
  `.nvmrc` out the same way.
- `.pypirc`: uploading, not installing.
- `noxfile.py`, `Makefile`, other scripts, and the PEP 723 block in a `.py`
  file. That they are code is not the reason, since `setup.py`,
  `hatch_build.py`, `pdm_build.py` and `toxfile.py` are code too. Those four
  are run by a tool of D1 because of their name, whenever it installs or makes
  an environment: `pip install .` or `tox` is enough, and nobody has to call
  them. A `noxfile.py` runs when somebody calls `nox`, which is a runner of
  programs and not in D1, as `make` is. Any fix may write a program that calls
  an installer, and a list of files that might has no end. 4 of the `.py` file
  versions of sample 1 hold such a block, two files on both sides.
- `.pre-commit-config.yaml`: hooks of any language, not Python's packages.
- `*.pth`, `sitecustomize.py`: code that runs at start, no package.
- The files of buildout, Pants and Bazel: not among D1's tools.

### D4. `pyproject.toml`, `setup.cfg` and `tox.ini` are refused whole

These three also hold the settings of linters, of a version-bump tool, of
pytest. A change of one is `Forbidden(PythonDependencies)` whatever part it
touches. Why:

- To refuse only the change of a dependency section, the core would need a
  TOML reader and an INI reader, and it takes no dependencies (ADR-001). An own
  reader that disagrees with the tool's in one corner lets a change through,
  which for this class means code that runs in the customer's CI.
- What a section means depends on the tool: `[tool.uv]`, `[tool.poetry]`,
  `[build-system]`, `[tool.hatch.envs.x]`, `[testenv]`. The list of the
  sections that install something would grow with each tool.
- For `pyproject.toml` it saves no fix that was measured: of 17 edits, 15 touch
  dependencies, the build or the resolver, and the other 2 are refused for
  their pytest section already.
- `package.json` is the precedent: it holds scripts and test settings and is
  refused whole (ADR-013 D4).

For `setup.cfg` and `tox.ini` the count points the other way: 4 of 1,842
fixes edit only a version-bump tool's settings or tox's commands there and
passed before. They are in for the simplicity of the rule, not for the
count.

*Together with ADR-124 D5.* When either side has a pytest section, the change
is also `DisablesTests(TestConfigChanged)`, second in the list, as
`patch_policy` orders the families. That rule stays: it names the second
reason, and it still stands if a later ADR lets dependency changes through.

### D5. Links

ADR-013 D6 holds unchanged: a link at a path of the class protects what it
points to, and no link of a fix may lead into the class or enclose a path of
it. One addition: for a link's own path and for what its target resolves to, a
component with a directory name of D2 is enough: `requirements`,
`requirements-*`, `requirements.d`, `constraints` or `.pixi`. A link
`requirements -> deps` *is* the directory whose `.txt` files pip reads, and has
no ending that says so. A regular file needs the ending, so an application
package `requirements/models.py` stays content.

The price is paid by a repository with an application package of such a name
that holds a link. The link is refused when a fix adds or changes it, and what
a link of the base leads to is protected as a whole: with
`apps/requirements/common -> ../../common`, every fix that edits a file in
`common/` is refused, while the same link in `apps/billing/` lets it pass.
`requirements-*` also matches the name of a link that is a file, since the
policy does not know what a link leads to: with
`docs/requirements-overview.md -> ../README.md`, every fix that edits
`README.md` is refused, and with `requirements_overview.md` it passes.
None of the 87 links in the trees of sample 1, and none of the 25,122 base links
of its fixes, stands at such a path or points to one.

### D6. Now, and until when

The class applies at once, although no Python replica exists. The policy
already judges `.py` files in repositories that mix languages, and without a
replica nothing at all tests such a change, which speaks for the refusal and
not against it.

It is to be opened again when a replica can prepare the lockfile of the fix
itself: then a dependency change can be tested, and refusing it only costs
fixes.

### D7. The run log and the guard bits

`"class":"PythonDependencies"` came within format 6, as ADR-124 D8 did it: no
log written before holds the name, and an older reader refuses it rather than
misreading it. A pass stored before this ADR can belong to a fix that is
refused today, also in a repository with a JavaScript replica (D6): D8 has five
such fixes. It stays the record of what that run decided. Nothing acts on it
again: a new run reads an old log only for its triage questions, which come
before any fix, and judges its own fix by the rules of its day.

The walk that finds what a protected link reaches keeps one bit per class and
one for each of its other guards. The others stood at fixed positions from 6
on, where the seventh class now is: a clash would have named an edit behind
`pytest.ini -> cfg` a dependency change, and the compiler does not see it. The
positions now count from the number of classes. 11 of 16 bits are used, and a
constant that does not compile past the sixteenth guards the end.

`MAX_PATCH_FILES` stays 324: a change still has at most one `Forbidden`, so
17 + 202 × 324 = 65,465 of the 65,536 values a log line may hold (ADR-081).

### D8. Measurement

**Sample 1** is the corpus of ADR-124 D9: 864 merged fixes of
PostHog, paperless-ngx and NetBox, each with every changed file on both sides
and the symlinks of its base. A throwaway crate outside the repository ran
`patch_policy` of `main` (a91be62e) and of this branch on each, once with the
file limit lifted, so that every change is judged, and once more at the
default limits for the fixes whose reasons differed (2026-12-24):

| | Fixes |
|---|---|
| Refused with `Forbidden(PythonDependencies)` | 8 (0.9 %) |
| of those, refused by `main` already | 3: paperless-ngx 13937 and 14190 (`TestConfigChanged`), PostHog 146486 (`Ci`) |
| newly refused | 5 (0.6 %): PostHog 147780, paperless-ngx 14656, NetBox 18841, 22389, 22612 |
| lost a reason, or gained one of another kind | 0 |

The figures in #449, 864 fixes, 8 that touch these files and 2 of the 8
refused before, are from the planning script of #69 (ADR-124 D9, "Against
planning"), which is not in the repository. The run above confirms the 864 and
the 8. The script's 2 counted the rules of ADR-124 only; the CI class takes the
third.

Two of the 864, PostHog 148684 and 148716, change no file on GitHub either, so
862 were judged. From the run with the limit lifted, 45 generated files over
1 MB in 34 fixes were left out, beside the other files of their fix: a first
run with them had not finished after nine minutes. None of the 45 has a name
of the class, and none of the 25,122 base links stands at or points to a path
of it, so none of them could be refused for it. The set was widened in review
(build hooks, Pixi, conda, further list names) and measured again whole; every
number here is of the set in D2, and none moved.

**Sample 2** tests D4 on more projects: `gh pr list --state merged --search
"fix in:title" --limit 300 --json files` with the same title filter, fetched
2026-12-24: Sentry 296, Saleor 291, Wagtail 230, Read the Docs 161, together
**978 fixes**. 26 (2.7 %) change a file of the class. This was read from the
file names and, for the configuration files, from the patches; the policy did
not run on it. `gh` lists at most 100 files of a pull request, so the longest
ones are cut (4 of the 978 reach that number).

| Edits in both samples (1,842 fixes) | All | No dependency, build or resolver setting touched | of those, passed before |
|---|---|---|---|
| `pyproject.toml` | 17 | 2 | 0 |
| `setup.cfg` | 3 | 3 | 2 (a version-bump tool's settings) |
| `tox.ini` | 3 | 2 | 2 (tox's own commands) |
| `setup.py` | 3 | 1 | 1 (in a change of 87 files, over the file limit anyway) |

One of the `tox.ini` edits changes a dependency taken from a git address.

**Names that are no dependency file.** The trees of sample 1 hold 83,205 files.
26 have a name of the class, and 25 get it:
`.github/scripts/coverage_report.py.lock` is `Ci`, which comes first. One of
the 26 is no dependency file, a rule fixture named
`posthog-sdk-major-pin.requirements.txt`. On GitHub 188,928 of 200,448 files
named `environment.yml` hold the word `dependencies` (code search, approximate,
2026-12-24), so the name nearly always means conda.

**Not measured:** projects that are no Django applications, libraries that
keep only linter settings in `setup.cfg`, and whether an agent's fixes touch
these files as often as people's do.

## Consequences

- A fix that changes one of the files is refused with the class named, the run
  ends, and a person takes over.
- About one human fix in 100 of sample 1 is refused for it, one in 170 that
  passed before. 4 of the 8 change dependency files only: a bug whose fix is
  another version of a package always goes to a person.
- A project that keeps linter settings in `setup.cfg` or `tox.ini` pays for
  each edit of them, also a harmless one (D4).
- The policy no longer passes a change that only the pull request's CI would
  have installed, as far as the known limits go.

### Known limits

1. **A file whose name only the project knows**: `deps/base.txt`, a list that
   `-r`, `setup.py` or `install_requires = file:` names, `dev-environment.yml`,
   or a build hook under a configured path (Hatch's `path`, PDM's
   `custom-hook`, Poetry's `script`). The policy sees the changed paths and the
   links, not the base tree, so it cannot follow such a setting. A change of the
   setting itself is refused.
2. **PEP 723 metadata** in a script, and code that calls an installer (D3).
3. **Tools outside D1**, and two of D1's readings whose names do not say so:
   the YAML files of a `condarc.d` directory, which conda reads from a checkout
   only when `CONDARC` names that directory or an environment's root holds it
   (where the CI's files set that up, a fix cannot change them); and
   `recipe.yaml`, `recipe.yml` and `package.xml`, which Pixi's newest source
   accepts as the manifest of a package it builds. Those three are names of
   other tools' files first, and `meta.yaml`, the recipe that conda-build reads
   by name, stays out with them: conda-build is not in D1.
4. **A link beneath a linked directory**: with `requirements -> deps` and
   `deps/base.txt -> ../lists/base` in the base, an edit of `lists/base` passes.
   This holds for every forbidden class: ADR-013 D6 resolves the links that
   stand at a protected path themselves, and ADR-124 D7 follows the others for
   Python's test files only.
5. **Other languages.** `Cargo.toml`, `go.mod`, `Gemfile`, `composer.json`,
   `pom.xml` and their lockfiles pass in a fix, although D1's argument holds for
   them. 0 of the 1,842 fixes change one. That says little: all seven projects
   are Python applications. Left open at STOP 1 of #449.

## Alternatives considered

- **Refusing `pyproject.toml` and `setup.cfg` only when a dependency section
  changes**: D4. Rejected.
- **Adding the names to `Dependencies`**: one class less, but the issue leaves
  that class alone, and a name of its own tells the reader of a refusal which
  list matched. Rejected.
- **Only the lockfiles and `requirements*.txt`**, whose edits are always
  dependency changes: `setup.py` runs at install, and `pyproject.toml` alone
  changes what CI installs in a project without a lockfile. Rejected.
- **Waiting for a Python replica**: D6. Rejected.
- **Every `.txt` file, or reading a file to see whether it looks like a
  requirements list**: `notes.txt` is a list of words too, and the check would
  guess. Rejected.

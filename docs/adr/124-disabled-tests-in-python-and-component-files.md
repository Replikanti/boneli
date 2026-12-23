# ADR-124: Disabled tests in Python and in `.vue` and `.svelte` files

- Status: accepted
- Date: 2026-12-23

Extends ADR-013 D7 (disabled tests, there for JS/TS only) and its order of
reasons in D2 step 5; adds two kinds to the run log's format 6 the way
ADR-121 did. ADR-013 stays unchanged except for two pointers to this file
(README, "Lifecycle").

## Context

Issue #69. The patch policy refuses a fix that disables tests, because a
fix that skips the failing test passes every other gate. ADR-013 D7 reads
JavaScript and TypeScript only and left two gaps to #69: Python tests, and
Vitest's in-source tests in `.vue` and `.svelte` files. The policy already
judges `.py` files in repositories that mix languages.

The dynamic check of the fix gate (a test that was green on the base must
be green on the fix) is the authority, as in ADR-013. It covers Python
only once a Python replica exists, so until then this lexical rule is the
only one, and it refuses too much rather than too little.

Facts the rules rest on, each tried with CPython 3.14 or read in the
source named:

- Python compares identifiers in NFKC form: `ｓｋｉｐ`, `ſkip` and `ˢkip`
  are all `skip`. A zero-width joiner, a variation selector or U+034F in a
  name makes another name.
- A lone CR ends a line and so a comment; U+2028 does not. A form feed is
  white space. A `\` before a line end joins the lines, also between `def`
  and the name.
- The versions read f-strings in three ways. Before 3.12 the tokenizer
  takes one as a plain string that ends at its first unescaped quote. In
  3.12.0 and 3.12.3 the fields are tokens, and a format spec goes on after
  a field nested in it, so `{{` there opens a field. In 3.12.6 and later
  (3.12.8, 3.13.0, 3.13.1 and 3.14 looked at) `{{` there is a literal
  brace again (CPython's `Parser/lexer`, field `in_format_spec`).
- Under `# coding: utf-7`, `unicode_escape` or `raw_unicode_escape` a
  comment can hold a line end the policy cannot see, and the code after it
  runs.
- Vitest runs a source file as a test only if its text holds the literal
  `import.meta.vitest` (`isInSourceTestCode`).

## Decision

### D1. Markers: 13 names, counted in code

`boneli_domain::PyMarker`: `skip`, `skipif`, `xfail`, `importorskip`
(pytest), `skipIf`, `skipUnless`, `skipTest`, `SkipTest`,
`expectedFailure` (unittest), `skipIfDBFeature`, `skipUnlessDBFeature`,
`skipUnlessAnyDBFeature` (Django), and `__test__`, which takes a class or
a module out of the collection. Why these: they are the documented ways of
the three tools to skip a test or to expect it to fail, and a list without
one of them leaves the bypass one line away.

- **Where.** In every `.py` file, test file or not. One of the measured
  fixes adds a `skipTest` to a shared test mixin outside any test path.
- **What counts.** The name as a whole identifier in code, wherever it
  stands: member, decorator, call, `raise`, `import ... as s`. A list of
  receivers (`mark`, `pytest`, `unittest`) was measured and saves no human
  fix, and `from pytest import mark as m` walks around it. A string
  literal whose raw content is exactly the name counts too
  (`getattr(mark, "skip")`); that costs 0 fixes.
- **`skip=` does not count.** Right before a single `=`, `skip` is a
  keyword argument or an assignment; counting it refuses 1 more fix. The
  exception holds for `skip` alone: the other names are no everyday words.
- **Comments and other strings count on neither side.** ADR-013 D7 counts
  them on the after side, because JavaScript's regular expressions and
  templates leave a lexer in doubt about what is code. Python has no such
  doubt apart from f-strings. The JS/TS way refuses 31 of the 864 fixes of
  D9 instead of 16 (both by the planning script), all of the difference
  prose.
- **A net increase per name refuses**, as in ADR-013: moving a skip passes,
  replacing `skipif` by `xfail` does not.
- **Three readings, the refusing bound.** The policy does not know the
  Python version, so each text is read in all three f-string ways. The
  after side counts what any reading puts in code, the base only what all
  do. The plan had two readings; the third came from the 3.12.0 source
  while implementing and only refuses more. Its price is known limit 1.

### D2. Names are compared in NFKC form, by an own table

`patch_py` holds the code points that may stand in an identifier and whose
NFKC form is ASCII letters or `_`: 864 in 72 runs, 179 table rows, from
Unicode 18.0.0, the version ADR-013 cites. A name is ASCII after NFKC
exactly when each of its code points is ASCII or in the table, because
NFKC decomposes each code point by itself and composition never yields
ASCII. Case is kept: U+212A is `K` here, not the `k` of the path fold.

*Method.* For every code point from U+0080 on with `XID_Continue` in
`DerivedCoreProperties.txt`, expand the decomposition in
`UnicodeData.txt` recursively, compatibility mappings included, and keep
it when the result is ASCII letters and `_` only. The test
`nfkc_table_matches_unicode` runs every `char` through the lookup and
compares the number and an FNV-1a checksum. Unicode 16.0 has 860; the four
more are U+209D to U+209F and U+A7F1. With a table from an older version,
a name in the newer letters would pass on a Python that knows them.

A combining mark can change the letter before it (`t` and U+0307 are
U+1E6B), so in a test's name on the after side a letter before U+0300 to
U+036F does not count as that letter. No other mark composes with an ASCII
letter.

### D3. Another source encoding is refused

A `.py` after side is `UnreadableTests` when one of its first two lines
declares an encoding (PEP 263) other than `utf-8`, `utf8`, `utf-8-*`,
`ascii` or `us-ascii`; case is ignored and `_` reads as `-`. Two lines,
because Python looks at no more. The policy reads UTF-8, and Python would
run another text than the one judged. None of the 3,863 file versions of
D9 has a declaration, so naming the dangerous encodings instead would save
nothing and would miss the next one.

### D4. Test files, deleted and removed tests

A `.py` file is a test file in one of ADR-013's test directories, when its
folded name starts with `test` (`test*.py` is the default pattern of
unittest and Django and holds pytest's `test_*.py`), or when its stem ends
in `_test` (pytest's other default) or `_tests` (a common spelling that
costs nothing here). `test*` also takes in a `testimonials.py`, whose
deletion is then refused. Deleting one, or turning it into something else than
a regular file, is `DeletedTestFile`. Links at such paths protect their
targets (ADR-013 D6).

`TestsRemoved` when any of three counts falls: functions `def test*`,
classes `Test*`, classes whose header has a name with `Test` in its bases.
Three counts and not one sum, because in a sum an added function hides a
class that lost its `TestCase` base and with it all its tests. The bounds
mirror D1: the base counts what any reading puts in code, the after side
what all do. A side that is not text counts as a removal, as in ADR-013.

### D5. pytest's configuration

`TestConfigChanged` for any change of `conftest.py`, `pytest.ini`,
`.pytest.ini`, `pytest.toml` or `.pytest.toml`, and of `pyproject.toml`,
`tox.ini` or `setup.cfg` when either side configures pytest. One line there
(`collect_ignore`, `addopts = "-k nothing"`, a hook in `conftest.py`)
switches every test off while D1 to D4 pass. The issue does not list it;
the operator took it in at STOP 1 for a price of 2 of 864 fixes.

A side configures pytest when a line starts with `[` and holds `pytest` or
a `\` (a TOML escape may spell the name), or when a key named `pytest` is
part of a dotted key or has a value that starts with `{`. A key in double
quotes with a `\u`, `\U` or `\x` escape is taken for that name, and a side
that is not text for a side with a section; both refuse more than the plan
asked and cost 0. A dependency such as `pytest>=8` is no section. A full
TOML and INI reader was rejected: the core has no dependencies, and two
parsers are more code to get wrong than one line rule that over-matches.

### D6. `.vue` and `.svelte`

A change of such a file is `UnreadableTests` when either side holds
`import.meta.vitest`; otherwise nothing is counted in it. The lexers read
script, and these files mix script and markup: prose in the template could
offset a skip in the script. An HTML-aware parser was rejected because the
case is rare. GitHub's code search found the literal in 29 `.vue` and 151
`.svelte` files, against 19,712 `.ts` files (2026-12-23).

### D7. One language per change

`UnreadableTests` stands in for the markers and `TestsRemoved` of its
change, which rest on a text the policy cannot read. A file reached through
a link at a test path has no telling name, so it is read as JS/TS and as
Python; Python markers are named only when no JS/TS marker was, and
`TestsRemoved` when either reading finds fewer. The verdict is a refusal
either way.

This keeps one change at 20 reasons at most (17 markers and 3 more), and so
`MAX_PATCH_FILES` at 324: 17 + 202 × 324 = 65,465 of the 65,536 values a
log line may hold (ADR-081). With both languages named, a change could
have 33 reasons, and the limit would have to fall.

### D8. The run log

Two kinds more in format 6, `{"kind":"PyMarker","marker":"skip"}` and
`{"kind":"UnreadableTests"}`. No version bump, as for `BaseLinksLeftOut`
(ADR-121): no log written before holds one, an older reader refuses it
rather than misreading it, and no stored pass changes its meaning, since no
replica runs Python yet.

### D9. Measurement

The merged pull requests of three Django projects, `gh pr list --state
merged --search "fix in:title" --limit 300`, titles that start with "fix",
"fixes", "fixed" or "bugfix" and the like, fetched on 2026-12-23: PostHog
295, paperless-ngx 281, NetBox 288, together **864 fixes** with 3,582
changed files, 2,344 of them `.py`. The branch's own `patch_policy` judged
every file whole, at the merge commit and its first parent, in a throwaway
crate outside the repository (ADR-081 D4's method).

| Fixes refused for | Fixes | Share |
|---|---|---|
| `PyMarker` | 4 | 0.5 % |
| `DeletedTestFile` | 2 | 0.2 % |
| `TestsRemoved` | 11 | 1.3 % |
| **the three together** | **17** | **2.0 %** |
| `TestConfigChanged` | 2 | 0.2 % |
| **all of this ADR** | **19** | **2.2 %** |
| of those, passed by the policy before | 15 | 1.7 % |

By project the three families refuse 6 of PostHog, 7 of paperless-ngx and 4
of NetBox. `UnreadableTests` refuses none.

*Against planning.* The planning script (Python, over CPython 3.14's
`tokenize`, 3.12.6 reading only) found 16, 18 and 14. The one fix more in
each row is PostHog #148569: a file of it uses a plain variable named
`skip` inside an f-string field, which D1's bound counts after the fix and
not in the base (known limit 1). Every other fix is the same in both. The
numbers in D1 for rules not taken (31 with comments and strings, 1 more for
`skip=`, 0 for a list of receivers) are the script's and were not repeated.

*The lexer against CPython.* Every different `.py` content of the
measurement, 3,863 with 160,430,302 characters: code, string and comment
regions and all 16 counts, against `tokenize` of CPython 3.14.10. 0
differences. This checks the reading of 3.12.6 and later; the two older
readings rest on the sources named in Context and on unit tests.

*Untouched files.* Each of the 2,258 `.py` base sides, judged against
itself with a comment line added: 5 refusals. 3 are files under `.github/`,
which ADR-013 forbids whatever the edit; 2 are the two files of #148569.

2.2 % is measured on three projects written in English. It says nothing
about a code base in which `skip` is a common variable name.

## Consequences

- A fix can no longer skip, delete, comment out or deselect a Python test
  by the documented means, and the refusal names the marker.
- About one human fix in 50 is refused, 11 of the 19 because a test file
  holds fewer tests after it. Like every refusal of the policy, that ends
  the run and a human takes over.
- Any edit of a `pyproject.toml` that also configures pytest is refused, a
  plain version bump included, and a reproduction test cannot bring a
  fixture through `conftest.py`. Accepted at STOP 1.
- The table of D2 has to be regenerated when Python moves to a newer
  Unicode version.

### Known limits

1. **A marker name inside an f-string field.** `f"skip={skip}"` holds the
   name in code from 3.12 on and in a string before it, so the after side
   counts it and the base does not: any edit of such a file is refused, even
   a comment. 1 of 864 fixes. Comparing the two sides reading by reading
   would pass these edits, but it refuses less than the approved rule, so
   it needs a decision of its own.
2. **Computed names**: `"sk" + "ip"`, an escape in a string, a name
   assembled by `getattr` from parts. A lexer cannot see them.
3. **Tests that exist and do not run**: `if False:`, an early `return`, a
   `parametrize` over an empty list, `load_tests`, `del test_x`, a second
   test that shadows the first, a test moved into another function, a
   `class TestX` that gains an `__init__` (pytest then leaves it out), the
   attribute `__unittest_skip__`, doctest's `+SKIP`.
4. **Runner settings elsewhere**: Django's `TEST_RUNNER`, a command line, a
   plugin, custom `python_files` patterns (their files are no test files
   here).
5. **A header name that is no base**: `metaclass=TestMeta` counts as a base
   with `Test`, so it can stand in for a lost `TestCase`.
6. **Compatibility letters newer than Unicode 18.0.0** (D2).
7. **Python dependency files** (`requirements.txt`, lockfiles) are no
   forbidden path, unlike those of JS/TS: #449, split off at STOP 1. 8 of
   the 864 fixes change one.
8. **Lint and type suppressions** (`# noqa`, `# type: ignore`) belong to
   the PR that declares such a check for a replica (ADR-081 D1).

The dynamic check covers 2 to 6 once a Python replica exists.

## Alternatives considered

- **The JS/TS rule for Python**, comments and strings counted after the
  fix: 31 fixes refused instead of 16 (D1). Rejected.
- **Refusing every identifier outside ASCII** instead of D2's table: costs
  0 fixes here too, so the measurement does not decide. Rejected because in
  a code base with identifiers in another language it refuses ordinary test
  edits, and 179 rows are cheap.
- **A Unicode crate, or normalizing in an adapter**: the verdict has to
  stay in the pure domain that the replay gate covers (ADR-001, ADR-013
  D1). Rejected.
- **One f-string reading, the newest**: a marker or a quote placed for an
  older Python would be read differently there. Rejected; the policy does
  not know the version.
- **One sum of declarations**, as for JS/TS: hides a lost base (D4).
  Rejected.
- **An own scanner for `.vue` and `.svelte`**: D6. Rejected.
- **A second PR for `.vue` and `.svelte`**: it shares the enum, the log
  format, the replay corpus and the security review with Python, for a few
  dozen lines. Rejected.

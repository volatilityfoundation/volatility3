Test guidelines (`test/`)
=========================

Tests are of two kinds: unit tests that need no memory image, and image-based tests (under `test/plugins/`, run in CI against sample images via `--volatility` and `--image`/`--image-dir`).  Test layout and tooling are being settled in issue #2118; the points marked (proposed) are the direction under discussion there, so follow them for new tests and expect maintainers to confirm the details.

Where tests go
--------------

* Tests live here, never appended to a plugin or core file.
* (proposed) Unit tests go under `test/unit/<area>/`, with a small number of areas (such as `linux`, `windows`, `addrspaces`), not a deep or overly specific tree.  Image-based tests stay under `test/plugins/`.  Don't add more loose files to the top of `test/`.
* Tests that need a CI memory sample are listed explicitly in `.github/workflows/test.yaml`; if yours does, add its `pytest` line there and check it actually ran.  (proposed) Unit tests that need no sample will be collected automatically, so don't add them to `test.yaml`.

How to write them
-----------------

* (proposed) Use `pytest`, with plain `assert`, fixtures and `monkeypatch`.  Don't use `unittest.TestCase`, and don't build your own harnesses (`__new__` plus patched properties, ad-hoc `DummyLayer`/`SimpleNamespace` fakes).
* (proposed) Shared helpers live in `conftest.py`: a context fixture, an in-memory layer builder, a fake for the symbol cache.  Reuse them, and add to them rather than writing private copies in each test file.  Unit tests must run with plain `pytest`, without needing `--volatility`.
* A fix comes with a minimal test that fails without the fix and passes with it; say in the pull request how it was verified.  A new plugin or entry point gets a test too (for volshell, a `--script` run whose exit value must be 0).
* Tests may run in parallel: don't depend on ordering, and make failures easy to identify.  Checking sensible output (e.g. line counts) is acceptable where exact output is unstable.
* Open files with `with` so they close even on failure.

Data, dependencies and tooling
------------------------------

* Test images and symbol files come from one configurable URL, defined once at the top of the test code.  Be cautious about downloading from servers the project doesn't control, and don't add large data files to the repository.
* Declare any new test dependency where the project lists its test dependencies (check `pyproject.toml` and the CI workflow), not only locally.
* Don't pin tool versions (e.g. ruff) to avoid breakage; fix issues as the tools report them.
* Tests must pass on the minimum supported Python (3.8); `ruff check` and `ruff format` apply here too.

Test guidelines (`test/`)
=========================

This describes the tests assuming the shared `test/conftest.py` (with its fixtures, below) is in place.  Anything not yet in the repository is labelled "proposed"; don't assume it exists.

How tests run
-------------

* Tests use `pytest`.  Install the dependencies with `pip install .[test]` (the `test` extra in `pyproject.toml`); `test/README.md` has a quick start.
* `test/conftest.py` provides the options `--volatility`, `--python`, `--image` and `--image-dir`, and runs any test taking an `image` argument once per image.  The test function name picks the images: `test_windows_*` runs on `win-*` images, `test_linux_*` on `linux-*`, `test_mac_*` on `mac-*`.
* `--volatility` is optional.  Tests that use the `volatility` fixture (image-based tests that run `vol.py` or `volshell.py`) fail with a clear message if it is missing; image-free tests need neither it nor any image, so plain `pytest` runs them.
* Image-based tests are in `test/plugins/windows/windows.py`, `test/plugins/linux/linux.py` and `test/test_volatility.py`.  The first two are not named `test_*.py`, so pytest only runs them when given the path.
* Tests that need no image work on the library directly: `test/test_intel_large_pages.py`, `test/test_pdbscan_kernel_offset.py`, `test/test_linux_socket_addresses.py`, `test/renderers/test_parquet_renderers.py` and `test/plugins/windows/test_scheduled_tasks.py` (the last uses `unittest.TestCase`).  Most build a `contexts.Context()` with a `physical.BufferDataLayer`; the fixtures below do the same job.
* CI (`.github/workflows/test.yaml`) runs only the files it lists: the two image-based plugin files (with the images and symbols it downloads from the volatility3-test-data release) and `test/test_intel_large_pages.py`.  A new test file is not run by CI unless it is added there, and several existing files (e.g. `test_pdbscan_kernel_offset.py`, `test_linux_socket_addresses.py`) are not.
* CI runs on Python 3.8.  `ruff check` and `ruff format --check` also cover `test/`.

Shared fixtures (`test/conftest.py`)
------------------------------------

For tests that need no image.  Each factory fixture is used as a function; see the docstrings in `conftest.py` for details.

* `context`: a new, empty `contexts.Context()`.
* `buffer_layer(data, name="memory_layer")`: adds a layer backed by `bytes`; returns its name.
* `intel_layer({virtual_address: bytes}, name="primary")`: builds 4-level x86-64 page tables (4 KB pages, every entry present and writable) over a generated physical layer named `memory_layer`, adds an `Intel32e` layer over it, and returns its name.  Addresses not in the mapping are invalid.
* `symbol_table(name, user_types=, symbols=, enums=)`: builds a small symbol table from ISF dicts and adds it to the context; returns its name.  The base types are little-endian with 64-bit pointers.  Objects are then created as `context.object("name!type", layer, offset)`.
* `module(symbol_table_name, layer_name, offset=0)`: a module registered in the context.
* `plugin_runner(PluginClass, **options)`: constructs the plugin as the CLI does (`construct_plugin`, no automagic), so every requirement must be supplied as an option; raises `UnsatisfiedException` if one is missing.  Returns a `PluginResult` with `columns`, `column_names`, `rows` (each with a `depth` and `values` keyed by column name), `column(name)` and `dicts()`.  Values keep their Volatility types and absent values are not converted.
* `file_handler`: a file handler class, used by `plugin_runner`, that keeps whatever the plugin writes with `self.open()` in `file_handler.files` (name to bytes) instead of the disk.
* `volatility` and `python`: the option values, for image-based tests.

These fixtures cover library code and plugins that need no OS symbols.  A Windows, Linux or Mac plugin that parses kernel structures needs a hand-built symbol table and memory for the structures it reads, or an image.

When you add a test
-------------------

* Tests live in `test/`, never inside a plugin or core file.
* A fix comes with a minimal test that fails without the fix and passes with it; say in the pull request how you verified it.
* For tests that need no image, write a `test/test_<topic>.py` with plain `pytest` functions and `assert`, using the fixtures above rather than building a private fake layer or harness.  If a helper you need is missing, add it to `conftest.py` instead of a private copy.  The example tests delivered with `conftest.py` (`test_fixtures_example.py`, if you add them) show each fixture in use.
* Make the test run in CI: add a `pytest ./test/test_<topic>.py` line to `.github/workflows/test.yaml` (as `test_intel_large_pages.py` has), or state in the pull request that it is not run there.  Image-based tests go in the existing `windows.py`/`linux.py` files, which CI already runs, and follow the naming that selects the images.
* Import plugins as `from volatility3.plugins import <module>`, never through `volatility3.framework.plugins.<module>` (which raises a warning).
* Add any new test dependency to the `test` extra in `pyproject.toml`; the CI installs only that.
* Keep test files small and don't add large data files to the repository.  Use `with` for files.
* Don't pin tool versions (e.g. ruff) to avoid breakage.

Proposed, not yet in place (issue #2118 under discussion)
----------------------------------------------------------

None of this exists; don't write code that relies on it until it is merged.

* A `test/unit/<area>/` directory layout for tests that need no image, with `test/plugins/` kept for image-based tests.
* CI collecting image-free tests automatically instead of listing each file in `test.yaml`.
* Standardising on `pytest` fixtures rather than `unittest.TestCase` (`test_scheduled_tasks.py` still uses it).

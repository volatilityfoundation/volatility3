Agent and contributor guidelines for Volatility 3
=================================================

For anyone (human or automated agent) preparing a pull request.  These summarise what maintainers repeatedly ask for in review.  Reviewers are volunteers: small, clear, easily verified changes merge fastest.

Before you start
----------------

* Read `CODING_STYLE.md`.
* Search open and closed pull requests and issues.  Don't open a near-duplicate; contribute to the existing one or say precisely what yours does better.
* If AI tools helped, say so in the description.  You remain responsible for understanding every line and defending your design in review.  The project must stay comprehensible and supportable by humans.
* Keep the change small and easy to review.  The description says what the problem is, why this fixes it, and how you verified it (images, kernels, Windows versions), not long generated notes.
* One logical change per pull request (one plugin per pull request).  Unrelated fixes, refactors, formatting-only edits and moved code go in separate PRs or commits, even one-liners.
* Very large PRs may be asked to be split: land groundwork/core first, then plugins one at a time.  For "fix in a future PR" comments, file an issue and link it.  Use `Fixes #123` in the description.
* Check the feature fits.  Likely declined: duplicates of existing functionality (e.g. `--filters`, shell tools), niche flags, formats or OSes nobody can test, and changes that only suit one UI.  A volshell snippet or external script is often the better home.

Checks that must pass
---------------------

* `ruff check` and `ruff format --check --diff` (what CI runs).
* Tests under `test/` (never in plugin files); add a minimal test for regression fixes, and new test dependencies to `test/requirements-testing.txt`.
* Minimum supported Python (`requires-python` in `pyproject.toml`, currently 3.8).
* Rebase onto the target branch; don't merge it in.  New work targets `develop`; release branches take only small critical fixes.

Plugin output: Volatility 3 is a library
----------------------------------------

Plugins feed web UIs and other programs as well as the CLI.  Return data; the renderer decides presentation.

* One fact per column with real types (`int`, `format_hints.Hex`, `datetime.datetime`, `bool`).  No values packed into strings, no "info"/"notes" text, no human formatting.
* No header, separator or summary rows.  Add a column or nest rows by depth instead.
* Missing data: `BaseAbsentValue` derivatives (`NotAvailableValue`, `NotApplicableValue`, `UnreadableValue`, `UnparsableValue`), never `"N/A"`, `"-"`, `""`, `0` or `"Error"`.  Helpers and code other plugins call return plain values (`None`) or raise; convert only when yielding to the TreeGrid.
* Never mark data in-band (such as "(deleted)" on a filename); use a separate column.  Report problems via logging, not in columns.
* Don't change columns or data based on an option.  No filtering, hiding or cosmetic options (the CLI has `--filters` and column hiding); a flag is fine if it skips real work.
* Time-bearing plugins output `datetime` and implement `TimeLinerInterface`.
* Don't use `open()` or ask for output directories: use `self.open(filename)`, with a `--dump` option rather than a separate dump plugin.
* Never `print()`, `exit()` or read the console.  Use `vollog = logging.getLogger(__name__)` and `progress_callback`.
* Don't hide which layer an offset comes from; never mix physical and virtual values in a column.

Parse accurately
----------------

This is a forensic tool: report what is in the image; don't guess, filter or tidy.

* Parse with the object system (symbol tables, ISF types, `class_types`, `cast`) rather than `struct` or hard-coded offsets.  Writing out a raw blob unchanged is fine.
* Prefer Volatility enumerations (data in symbol JSON, `get_enumeration`) over Python enums or flag tables in code.
* Don't reinterpret ambiguous data in ways that could mislead or that malware could exploit (guessing encodings, re-splitting command lines, sanitising names).  Changes to how evidence is presented need team discussion.
* Avoid heuristics and fuzzy matching; if unavoidable, make them specific, document false-positive risk and use verifiable evidence.
* No magic numbers (page sizes, masks, structure sizes, limits).  Derive them from the layer, symbols or fields, or put them in `volatility3.framework.constants` (e.g. `constants.linux`, `constants.windows`) and say where they come from.  Explain why any guard or limit has its value.
* Don't hard-code names like `"kernel"`, `"primary"`, `"ntkrnlmp"`; take them from config, the module or the object.
* Tolerate partial, corrupt and smeared structures: check only what you need, guard against endless loops, handle invalid memory.
* Don't cast to `int`/`str` without reason (it discards type, offset and layer information); comment where memory use justifies it.
* Reuse existing machinery (arrays, string helpers, `ScannerInterface`/`layer.scan`, `pefile`, other plugins' classmethods).

Errors and logging
------------------

* Catch specific exceptions (e.g. `InvalidAddressException`), never bare `except:`; avoid `except Exception` unless re-raising or logging.  Classmethods and framework code raise; the caller decides.  Raise specific `VolatilityException` subclasses (e.g. `SymbolSpaceError`).
* Never swallow failures silently: log with `vollog` (debug is fine) so someone can tell what happened.  Skipped items go at a quiet level.  Handle failures per item so one bad entry doesn't hide good ones.
* Signal failure by raising or returning `None`, not empty strings, empty results or plausible fake values (e.g. pid 0).
* Pass log arguments as parameters, not f-strings (`vollog.debug("Found %s", name)`; ruff's `G` rules are enabled).  Use `vollog.warning` for user-visible problems.  Deprecations use `warnings.warn`.
* Messages are calm and informative: no exclamation marks, don't blame the user.
* Use `with` for files.

Plugin and API structure
------------------------

* Shared code is a `classmethod`, never a `staticmethod` in versionable classes (all plugins), even private ones: static methods can't reach their class or version.  Signature: `context` first, then simple values (layer name, module or symbol table name, offset), not layer/module/kernel objects; pass the rest by keyword.
* `_` prefix for internal helpers; anything else is public API.  No `__double_underscore` names, and no property that duplicates a public member.
* Only `run` and `generator` read `self.config`; other methods take parameters.
* Don't inherit from another plugin to share code.  Call its classmethods and declare a `requirements` entry; subclasses list only extra requirements.
* Declare accurate `requirements` for every plugin, scanner or versioned component used (`VersionRequirement`; prefer `ModuleRequirement` for new plugins).  Names must be unique.
* The framework and layers must not import plugins (import loops, hidden config); fix the dependency rather than moving code around the cycle.
* Initialise instance attributes in `__init__`.  No module/class-level state (singletons, caches) that outlives a run.
* Don't use other objects' private members or alter core abstractions for one plugin.
* Data tables and name lists go in JSON files (like `getsids`) or the constants package, not plugin code.
* Prefer one parameterised function or plugin with options over near-identical copies.
* Optional dependencies fail gracefully with a clear message; avoid new dependencies for small gains.

Versioning
----------

* Versioned components (`VersionableInterface`) carry `_version = (MAJOR, MINOR, PATCH)`:
    * MAJOR: removing or changing something others rely on, including a new parameter without a default, a changed return type or dropping `Optional`.
    * MINOR (PATCH reset to 0): adding a method, class, field or defaulted parameter, or changing a plugin's output format.
    * PATCH: internal changes.  Bump it on every component you change so problems can be traced.
* Requirement checks ignore PATCH, so anything callers must detect needs MINOR or higher.  Plugins whose classmethods are used by others start at `(1, 0, 0)`.
* Prefer additive changes: add a new method rather than changing an existing one's meaning (e.g. `is_valid`).  Never lower a version.
* Unversioned framework classes (Linux/Windows extensions, `module`, intel layer) fall under the framework version: one MINOR bump per PR in `volatility3/framework/constants/_version.py` (PATCH if invisible), and plugins using the addition raise `_required_framework_version` to it.  Don't copy that value from another plugin.  Record API changes in `API_CHANGES.md`.
* Don't remove or rename public API.  Deprecate with `volatility3.framework.deprecation`, keep it working (including old plugin names) for at least a year, give a removal date (`YYYY-MM-DD`) and a calm message ("no longer recommended and will be removed in a future release; use X"), then remove only with a MAJOR bump.  Forwarders to new versioned modules check the version and fail clearly.  Private members may change freely.
* Changes to layers, automagic, symbol handling or other cross-plugin components are delicate: keep them minimal, explain the reasoning and testing, expect review by the platform maintainer.

Code style highlights (see `CODING_STYLE.md`)
---------------------------------------------

* Import packages and modules, not classes or functions (`typing`, `collections.abc` exempt).
* Annotate every signature (`Optional`, precise types, not `Any`); Google/Napoleon docstrings for public and non-trivial functions, including return values and failure behaviour.
* Descriptive names, no single letters; don't shadow builtins.
* f-strings with format modifiers (`f"0x{offset:x}"`), except in logging.
* `is None`/`is not None`; implicit truthiness for sequences; `not x`, not `x == 0`.
* No mutable defaults or mutable global state; keyword arguments in longer calls.
* Simple control flow over dense one-liners and clever regexes.
* No author names or contact details in source files.
* Documentation lives mainly in docstrings; keep user docs accurate for the release, avoid lists that go stale, and don't endorse third-party tools.

Review
------

* Maintainers separate blockers from preferences ("not a showstopper").  Fix blockers; for preferences change the code or explain why not.
* Respond to comments and push fixes to the same PR.  Don't edit someone else's PR; propose changes in your own.
* Platform changes (Linux, Windows, Mac) may wait for that platform's maintainer.  Reviews are slow: be patient and don't open duplicates.

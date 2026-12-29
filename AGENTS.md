Agent and contributor guidelines for Volatility 3
=================================================

For anyone (human or automated agent) preparing a pull request.  These summarise what maintainers repeatedly ask for in review.  Reviewers are volunteers: small, clear, easily verified changes merge fastest.

The general rules below apply to the whole project.  More specific guidance lives in the directory you are changing; read those files too:

| Path | Covers |
|---|---|
| `volatility3/framework/AGENTS.md` | Core (layers, automagic, contexts, constants, configuration) and framework versioning |
| `volatility3/framework/symbols/AGENTS.md` | Symbol tables and the Linux/Windows/Mac extension classes |
| `volatility3/framework/plugins/AGENTS.md` | Core-maintained plugins |
| `volatility3/plugins/AGENTS.md` | Plugins (per-OS) |
| `volatility3/cli/AGENTS.md` | `vol.py`, volshell, CLI renderers |
| `test/AGENTS.md` | Tests |
| `development/AGENTS.md` | Standalone developer scripts |
| `doc/AGENTS.md` | Documentation |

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
* The tests under `test/` (see `test/AGENTS.md`).
* Minimum supported Python (`requires-python` in `pyproject.toml`, currently 3.8).
* Rebase onto the target branch; don't merge it in.  New work targets `develop`; release branches take only small critical fixes.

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
* Never swallow failures silently: log with `vollog = logging.getLogger(__name__)` (debug is fine) so someone can tell what happened.  Skipped items go at a quiet level.  Handle failures per item so one bad entry doesn't hide good ones.
* Signal failure by raising or returning `None`, not empty strings, empty results or plausible fake values (e.g. pid 0).
* Pass log arguments as parameters, not f-strings (`vollog.debug("Found %s", name)`; ruff's `G` rules are enabled).  Use `vollog.warning` for user-visible problems.  Deprecations use `warnings.warn`.
* Messages are calm and informative: no exclamation marks, don't blame the user.
* Never `print()`, `exit()` or read the console (volshell is the exception).  Use `with` for files.

API shape
---------

* Shared code is a `classmethod`, never a `staticmethod` in versionable classes (all plugins), even private ones: static methods can't reach their class or version.  Signature: `context` first, then simple values (layer name, module or symbol table name, offset), not layer/module/kernel objects; pass the rest by keyword.
* `_` prefix for internal helpers; anything else is public API.  No `__double_underscore` names, and no property that duplicates a public member.
* Don't use other objects' private members or alter core abstractions for one component.
* Initialise instance attributes in `__init__`.  No module/class-level state (singletons, caches) that outlives a run; Volatility may run inside a long-lived service.
* Data tables and name lists go in JSON files or the constants package, not code.
* Prefer one parameterised function over near-identical copies.
* Optional dependencies fail gracefully with a clear message (import must not break without them); avoid new dependencies for small gains, and prefer the standard library (e.g. `hashlib`).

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

Versioning (applies everywhere)
-------------------------------

* Versioned components (`VersionableInterface`) carry `_version = (MAJOR, MINOR, PATCH)`:
    * MAJOR: removing or changing something others rely on, including a new parameter without a default, a changed return type or dropping `Optional`.
    * MINOR (PATCH reset to 0): adding a method, class, field or defaulted parameter, or changing a plugin's output format.
    * PATCH: internal changes.  Bump it on every component you change so problems can be traced.
* Requirement checks ignore PATCH, so anything callers must detect needs MINOR or higher.
* Prefer additive changes: add a new method rather than changing an existing one's meaning (e.g. `is_valid`).  Never lower a version.
* Don't remove or rename public API.  Deprecate with `volatility3.framework.deprecation`, keep it working (including old plugin names) for at least a year, give a removal date (`YYYY-MM-DD`) and a calm message ("no longer recommended and will be removed in a future release; use X"), then remove only with a MAJOR bump.  Private (`_`) members may change freely.
* Framework-level versioning (`_version.py`, `API_CHANGES.md`, `_required_framework_version`) is in `volatility3/framework/AGENTS.md`.

Review
------

* If filing a bug report or a pull request, be concise and for bug reports use the bug template (`.github/ISSUE_TEMPLATE/bug_report.md`).
* Maintainers separate blockers from preferences ("not a showstopper").  Fix blockers; for preferences change the code or explain why not.
* Respond to comments and push fixes to the same PR.  Don't edit someone else's PR; propose changes in your own.
* Platform changes (Linux, Windows, Mac) may wait for that platform's maintainer.  Reviews are slow: be patient and don't open duplicates.

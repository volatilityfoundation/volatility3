Plugin guidelines (`volatility3/plugins/`)
==========================================

Plugins, organised by OS (`windows/`, `linux/`, `mac/`).  Read the root `AGENTS.md` too.  The rules below are the same as in `volatility3/framework/plugins/AGENTS.md`.

* One plugin per pull request, with a short justification of why it is needed and what images it was tested on.  Don't open a near-duplicate of an existing or in-progress plugin.
* Features that duplicate existing functionality, are fuzzy or unsound (unverifiable heuristics), or target something no maintainer can test are likely to be declined; offer a volshell snippet or script instead.  Support for a new format or OS needs someone able to maintain it.
* Put the plugin under the right OS directory and follow the established naming.  Older neighbouring plugins may predate these rules; follow the rules below, not their style.

Output: Volatility 3 is a library
---------------------------------

Plugins feed web UIs and other programs as well as the CLI.  Return data; the renderer decides presentation.

* One fact per column with real types (`int`, `format_hints.Hex`, `datetime.datetime`, `bool`).  No values packed into strings, no "info"/"notes" text, no human formatting.  Column names use initial capitals.
* No header, separator or summary rows.  Add a column or nest rows by depth instead.
* Missing data: `BaseAbsentValue` derivatives (`NotAvailableValue`, `NotApplicableValue`, `UnreadableValue`, `UnparsableValue`), never `"N/A"`, `"-"`, `""`, `0` or `"Error"`.  Helpers and classmethods other plugins call return plain values (`None`) or raise; convert only when yielding to the TreeGrid.
* Never mark data in-band (such as "(deleted)" on a filename); use a separate column.  Report problems via logging, not in columns.
* Don't change columns or data based on an option.  No filtering, hiding or cosmetic options (the CLI has `--filters` and column hiding); a flag is fine if it skips real work.  Don't copy Vol2 flags just because Vol2 had them, and avoid `--verbose` (clashes with `-v`).
* Time-bearing plugins output `datetime` and implement `TimeLinerInterface`.
* When writing out a file, don't use `open()` or ask for output directories: use `self.open(filename)`, with a `--dump` option rather than a separate dump plugin.  Dump filenames are sanitised and unique (include the offset).
* Never `print()`, `exit()` or read the console.  Use `vollog` and `progress_callback`.
* Don't hide which layer an offset comes from; never mix physical and virtual values in a column.

Structure
---------

* Only `run` and `generator` read `self.config`; other methods take parameters.
* Reusable helpers are `classmethod`s (never `staticmethod`), `context` first, then simple values, the rest by keyword.  Internal helpers start with `_`.
* Don't inherit from another plugin to share code.  Call its classmethods and declare a `requirements` entry; subclasses list only extra requirements.  Don't split one plugin's `run` and generator across plugins by inheritance.
* Declare accurate `requirements` for every plugin, scanner or versioned component used (`VersionRequirement`; prefer `ModuleRequirement` for new plugins).  Requirement and config names must be unique.  Don't depend on a whole other plugin for one helper.
* Data tables, name lists and large constants go in a JSON file (like `getsids`) or the constants package, not the plugin.
* One plugin with options rather than variants.  Generators take parameters, not `self.config`.
* Parse with Volatility objects, not `struct`; no heuristics or guessing; derive or name magic numbers.  See the root `AGENTS.md`.
* Use existing machinery: scanners (`layer.scan`), `pefile`, existing classmethods.  Don't contort a plugin to fit the scanner framework if it doesn't help.
* Tolerate smear, corruption and missing members (`PrcbData`-style): guard, log, carry on.

Versioning of plugins
---------------------

* Every plugin exposing a classmethod has `_version`; new plugins start at `(1, 0, 0)` (never `(0, 0, 0)` for something others rely on).
* Output format changes bump MINOR; functional changes at least PATCH.  Changing a classmethod's signature or return value is MAJOR: instead add a new classmethod and keep the old one unchanged.  Static methods count as API.
* Bump PATCH on every plugin you change, even when only its requirements changed.
* Set `_required_framework_version` to the framework version that introduced what you use (current if unsure); don't copy it from another plugin.  If you depend on another plugin's change, require its new version.
* Don't rename or remove plugins or their old names; deprecate and keep them working (see the root `AGENTS.md`).  Full plugin names such as `windows.devicetree.Devicetree` must keep working.

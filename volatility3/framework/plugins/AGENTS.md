Core plugin guidelines (`volatility3/framework/plugins/`)
=========================================================

Core-maintained plugins (`banners`, `timeliner`, `isfinfo`, `windows/`, `linux/`, `mac/` and so on).  Read the root `AGENTS.md` too.  Contributors copy what they see here, so these plugins are held to the highest standard: follow every rule below even where a neighbouring file doesn't.

* New plugins normally go in `volatility3/plugins/`; this directory is for plugins the core team maintains.
* Changes to Linux, Mac or Windows plugins may wait for sign-off from that platform's maintainer.
* Core plugins are consumed as API by other plugins; treat classmethods as public API.

Output: Volatility 3 is a library
---------------------------------

Plugins feed web UIs and other programs as well as the CLI.  Return data; the renderer decides presentation.

* Import from `volatility3.plugins` even for `volatility3.framework.plugins`, the name spaces are the same, designed that way so users can override core plugins if needed, but importing framework plugins from their namespace directly will raise a warning.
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

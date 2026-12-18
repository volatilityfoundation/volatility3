Core framework guidelines (`volatility3/framework/`)
====================================================

Layers, automagic, contexts, configuration, constants, interfaces and renderers.  Read the root `AGENTS.md` too.

Be careful
----------

* Changes to layers, automagic, symbol handling or other cross-plugin components are delicate.  Keep them minimal, explain the reasoning and testing, and expect review by the relevant platform maintainer.  Large core changes arrive before the plugins that use them.
* Keep plugin-specific needs inside the plugin; don't alter core abstractions to suit one plugin.
* Don't make OS-agnostic layers OS-specific.  Architecture constants belong with the architecture (`constants.architectures`), not in `constants.linux`.
* Expose only what is worth being API: the internals of a layer should stay internal.
* Core must not import plugins (import loops, hidden configuration) or UI/renderer types; fix the dependency rather than moving code around a cycle.
* Symbol tables are effectively immutable.  The configuration must fully reproduce a run; no hidden parameters, and config values come from `SimpleTypes` (no floats).
* Drill down through layers rather than assuming names; never hard-code `primary`, `memory_layer`, page size or masks.  There is no reliable way yet to identify "the physical layer"; if you must assume one, add a `FIXME`.
* Per-instance state stays per instance (don't write layer-class metadata that could bleed into other layers).
* Prefer generic interfaces (e.g. a cache-manager interface) over a specific implementation such as SQL.
* A stacker stacks layers; extra discovery (e.g. VMCOREINFO) is its own automagic with its own priority.

Environment independence
------------------------

* Core code is UI-agnostic: no assumptions about the filesystem.  Use `ResourceAccessor` for URLs and compressed files, and keep temporary files in the temp directory or memory.
* `--offline` must stop every path that could open a URL.
* Caches belong inside the component (look up, else compute and store), not in a separate plugin.  Cache identification must be reliable (layer names aren't unique across runs), `--clear-cache` must reset to a clean state, and wrong cached data is worse than slow.
* Speed claims need profiling data; don't trade correctness for speed or disable a check.  OS-specific work mustn't slow other OSes.
* Raise the minimum Python only when a feature needs it, not at end-of-life.  No heavy new dependency for one feature.

Constants and versioning
------------------------

* Constants live in `volatility3.framework.constants` (`linux`, `windows`, `architectures`), named, commented with their origin and, where it is a limit, why.  Expose a limit as a constant, then a class attribute, rather than a new parameter.
* The framework has its own version in `constants/_version.py`.  Unversioned classes (Linux/Windows/Mac extension classes, `module`, layers, interfaces) are covered by it:
    * Additions: one framework MINOR bump per PR.
    * Removals or changes: MAJOR (avoid; add a new method and deprecate the old).
    * Invisible internal changes: PATCH.
* Record API changes in `API_CHANGES.md` in clear, grammatical sentences.
* Anything using a new framework feature sets `_required_framework_version` to the version that introduced it (current version if unsure); don't copy it from another plugin.  Update the consumers' requirements in the same PR.
* Interface files that are never instantiated may have typing fixed without a MINOR bump, but bump PATCH to tell versions apart.

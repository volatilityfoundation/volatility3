CLI guidelines (`volatility3/cli/`)
===================================

`vol.py`, volshell, argument parsing and the CLI renderers.  Read the root `AGENTS.md` too.

* The CLI is a general tool for the framework.  Don't add output tweaks for one downstream use (e.g. Splunk/Elastic formatting, adding a filename column); write a separate tool or pipe the output through a script.  Don't change output for only one renderer so that formats differ.
* Don't add parameters via environment variables.  Settings use CLI options (such as `--remote-isf-url`) and the `vol.json` config override.
* Changing option names or plugin invocation (full plugin names must keep working) is a compatibility change; don't contract or abbreviate names without a plan for all cases.  Help text must be clear (a "filter" keeps what matches, like Python's `filter`).
* `--offline` must cover every code path that could open a URL.
* Absent values and renderer types are handled here, at the last moment: plugins return plain data.
* volshell: don't tie generic volshell to a specific plugin; helper functionality that a plugin does better stays in the plugin, and short recipes belong in volshell snippets.  `print` is the existing convention inside volshell; elsewhere use `vollog`.
* Don't assume the physical layer or a layer name when adding commands; find it from the context and add a `FIXME` if it only works on Intel.

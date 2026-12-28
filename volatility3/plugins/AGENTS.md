Plugin guidelines (`volatility3/plugins/`)
==========================================

Plugins, organised by OS (`windows/`, `linux/`, `mac/`).  Read the root `AGENTS.md` too.  These rules apply in addition to the ones in `volatility3/framework/plugins/AGENTS.md` with must also be applied.

* One plugin per pull request, with a short justification of why it is needed and what images it was tested on.  Don't open a near-duplicate of an existing or in-progress plugin.
* Features that duplicate existing functionality, are fuzzy or unsound (unverifiable heuristics), or target something no maintainer can test are likely to be declined; offer a volshell snippet or script instead.  Support for a new format or OS needs someone able to maintain it.
* Put the plugin under the right OS directory and follow the established naming.  Older neighbouring plugins may predate these rules; follow the rules below, not their style.

Symbols and OS extension guidelines (`volatility3/framework/symbols/`)
=====================================================================

Symbol tables, `intermed.py`, and the Linux/Windows/Mac extension classes (`extensions`, `LinuxUtilities`, `module`, `task_struct`, `_EPROCESS` and so on).  Read the root `AGENTS.md` and `volatility3/framework/AGENTS.md` too.

* Extension classes are public API.  Adding a method or attribute needs a framework MINOR bump (once per PR) and raises the `_required_framework_version` of every plugin that uses it.  Removing, renaming or changing a signature is a MAJOR change: keep the old one, route it to the new, and deprecate it.  An old method must not suddenly need an extra argument; add a new method.
* Not versioned in detail (the Linux `extensions/__init__.py` is huge): new functionality should go into small, separately versioned modules (like `tainting`) rather than growing it.  Callers check the module's version.  Don't add pass-throughs to old locations unless you are keeping old API working, and don't give wrapper interfaces a default version.
* Use `get_` for methods whose name would clash with a member (`get_name`, not `name`), and don't add a property that duplicates a public member.
* Use the object system: `child_template`, `relative_child_offset`, enumerations and `is_valid`-style checks rather than poking `vol.members` or reading raw bytes.  Don't change what `is_valid` means; add a new method.
* Check validity first where practical instead of throwing and catching, and never require a whole structure to be valid when you only need part of it.
* Sanity limits and magic values go in `constants.linux`/`constants.windows` with the reasoning in a comment (not a link to a dead tool).  Hard-coded byte patterns must be tested across architectures (x86, PAE, x64).
* Use symbol-table native types, not static fallback native types.
* Mac symbol work: don't invent new shifting mechanisms for symbol tables; module offsets, not symbol-table shifts, are how addresses move.

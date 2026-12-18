Developer scripts guidelines (`development/`)
============================================

* These are standalone scripts, not part of the `volatility3` package.  They have their own logger and don't use `vollog`, and they don't need the library's versioning or deprecation rules.
* They may break between releases; keep them simple and dependency-light.
* `ruff check` and `ruff format` still apply.

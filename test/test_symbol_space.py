"""Version checks of the symbol space when it holds a native symbol table.

A VMware layer adds a native table to the symbol space. Native tables have no
producer metadata, so verify_table_versions has to skip them like other tables
without a producer.
"""

from volatility3.framework import contexts
from volatility3.framework.symbols import native


def test_verify_table_versions_skips_native_tables():
    context = contexts.Context()
    context.symbol_space.append(native.NativeTable("vmware", native.std_ctypes))

    assert context.symbol_space.verify_table_versions(
        "dwarf2json", lambda version, datetime: False
    )
    assert context.symbol_space.verify_table_versions(
        "dwarf2json", lambda version, datetime: False, ["vmware"]
    )

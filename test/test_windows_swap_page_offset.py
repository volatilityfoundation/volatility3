"""Reads that start inside a paged out page, in the Windows Intel layers.

The page tables are built by hand: the PTE for virtual address 0x1000 is a
software PTE that names a slot in page file 0, and the page at 0x2000 is
present.
"""

import struct

import pytest

from volatility3.framework import contexts
from volatility3.framework.layers import intel, physical

PAGE = 0x1000
PRESENT_RW_USER = 0x7
IN_PAGE_FILE = 1 << 7
SLOT = 5

# (layer class, entry format, number of tables, bit where the page file offset starts)
X64 = (intel.WindowsIntel32e, "<Q", 4, 32)
PAE = (intel.WindowsIntelPAE, "<Q", 3, 32)
X86 = (intel.WindowsIntel, "<I", 2, 12)


def slot_content(slot):
    """Each slot starts with "Snn", has "Mnn" at 0x100 and ends with "Enn!"."""
    content = bytearray(PAGE)
    content[0:3] = b"S%02d" % slot
    content[0x100:0x103] = b"M%02d" % slot
    content[PAGE - 4 :] = b"E%02d!" % slot
    return bytes(content)


def build(arch):
    cls, fmt, levels, bit_offset = arch
    size = struct.calcsize(fmt)
    tables = [PAGE * (i + 1) for i in range(levels)]
    memory = bytearray(PAGE * (levels + 1))
    for upper, lower in zip(tables, tables[1:]):
        struct.pack_into(fmt, memory, upper, lower | PRESENT_RW_USER)
    struct.pack_into(fmt, memory, tables[-1] + size, SLOT << bit_offset | IN_PAGE_FILE)
    next_page = len(memory)
    memory += b"NEXT".ljust(PAGE, b"\0")
    struct.pack_into(fmt, memory, tables[-1] + 2 * size, next_page | PRESENT_RW_USER)

    context = contexts.Context()
    context.add_layer(
        physical.BufferDataLayer(context, "test.memory", "memory", bytes(memory))
    )
    page_file = b"".join(slot_content(slot) for slot in range(16))
    context.add_layer(
        physical.BufferDataLayer(context, "test.swap0", "swap0", page_file)
    )
    context.config["test.intel.memory_layer"] = "memory"
    context.config["test.intel.page_map_offset"] = tables[0]
    context.config["test.intel.swap_layers"] = True
    context.config["test.intel.swap_layers.swap_layers0"] = "swap0"
    layer = cls(context, "test.intel", "intel")
    context.add_layer(layer)
    return layer


@pytest.mark.parametrize("arch", [X64, PAE, X86], ids=["x64", "pae", "x86"])
class TestReadsInsideAPagedOutPage:
    def test_a_read_at_the_start_of_the_page(self, arch):
        layer = build(arch)
        assert layer._translate(PAGE) == (SLOT * PAGE, PAGE, "swap0")
        assert layer.read(PAGE, 3) == b"S05"

    def test_a_read_inside_the_page_starts_at_that_offset(self, arch):
        layer = build(arch)
        assert layer._translate(PAGE + 0x100) == (SLOT * PAGE + 0x100, PAGE, "swap0")
        assert layer.read(PAGE + 0x100, 3) == b"M05"

    def test_a_read_across_the_end_of_the_page_continues_in_the_next_page(self, arch):
        layer = build(arch)
        assert layer.read(2 * PAGE - 4, 8) == b"E05!NEXT"

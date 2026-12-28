"""Unit tests for Intel page-table translation layers (Intel, IntelPAE, Intel32e, Windows, Linux)."""

import struct
from typing import Any, Dict, Optional

import pytest

from volatility3.framework import contexts, exceptions
from volatility3.framework.layers import intel, physical

PRESENT_RW_USER = 0x7
DIRTY = 1 << 6
PS = 1 << 7
PAT_LARGE = 1 << 12
PROTNONE = 1 << 8
TRANSITION = 1 << 11

PAGE_4K = 0x1000
PAGE_2M = 1 << 21
PAGE_4M = 1 << 22
PAGE_1G = 1 << 30


def _make_layer(
    cls,
    memory: bytes,
    page_map_offset: int,
    extra_config: Optional[Dict[str, Any]] = None,
    swap_memory: Optional[bytes] = None,
):
    context = contexts.Context()
    context.add_layer(
        physical.BufferDataLayer(context, "test.buffer", "buffer", memory)
    )
    context.config["test.intel.memory_layer"] = "buffer"
    context.config["test.intel.page_map_offset"] = page_map_offset
    if swap_memory is not None:
        context.add_layer(
            physical.BufferDataLayer(context, "test.swap", "swap0", swap_memory)
        )
        context.config["test.intel.swap_layers"] = True
        context.config["test.intel.swap_layers.swap_layers0"] = "swap0"
    if extra_config:
        for key, value in extra_config.items():
            context.config[key] = value
    layer = cls(context, "test.intel", "intel")
    context.add_layer(layer)
    return layer


def _build_intel32e_memory():
    """Build a 6 MiB physical buffer with 4 KiB, 2 MiB, and 1 GiB page-table mappings.

    Layout:
      0x001000: PML4
      0x002000: PDPT
      0x003000: PD (for VA 0x00000000 .. 0x3FFFFFFF)
      0x004000: PT (for VA 0x00000000 .. 0x001FFFFF)

    Virtual mappings:
      VA 0x000000 -> PA 0x010000 (4 KiB, dirty)
      VA 0x001000 -> PA 0x011000 (4 KiB, contiguous with VA 0x000000)
      VA 0x002000 -> unmapped (not present)
      VA 0x003000 -> PA 0x015000 (4 KiB, non-contiguous)
      VA 0x004000 -> PA 0x800000 (4 KiB, valid PTE but beyond physical buffer size)
      VA 0x200000 -> PA 0x200000 (2 MiB large page, with PAT_LARGE bit set)
      VA 0x40000000 -> PA 0x000000 (1 GiB huge page, maps physical 0x0..0x3FFFFFFF,
                                    only first 6 MiB valid in physical buffer)
    """
    mem = bytearray(0x600000)
    pml4, pdpt, pd, pt = 0x1000, 0x2000, 0x3000, 0x4000

    struct.pack_into("<Q", mem, pml4 + 0 * 8, pdpt | PRESENT_RW_USER)
    struct.pack_into("<Q", mem, pdpt + 0 * 8, pd | PRESENT_RW_USER)
    # 1 GiB huge page at PDPT[1] -> PA 0x0
    struct.pack_into("<Q", mem, pdpt + 1 * 8, 0x0 | PRESENT_RW_USER | PS)

    # PD[0] -> PT, PD[1] -> 2 MiB large page at PA 0x200000 with PAT_LARGE
    struct.pack_into("<Q", mem, pd + 0 * 8, pt | PRESENT_RW_USER)
    struct.pack_into("<Q", mem, pd + 1 * 8, PAGE_2M | PRESENT_RW_USER | PS | PAT_LARGE)

    # PT entries
    struct.pack_into("<Q", mem, pt + 0 * 8, 0x10000 | PRESENT_RW_USER | DIRTY)
    struct.pack_into("<Q", mem, pt + 1 * 8, 0x11000 | PRESENT_RW_USER)
    # PT[2] left zero (not present)
    struct.pack_into("<Q", mem, pt + 3 * 8, 0x15000 | PRESENT_RW_USER)
    struct.pack_into("<Q", mem, pt + 4 * 8, 0x800000 | PRESENT_RW_USER)

    # Distinct byte patterns in mapped physical frames
    mem[0x10000:0x11000] = b"A" * PAGE_4K
    mem[0x11000:0x12000] = b"B" * PAGE_4K
    mem[0x15000:0x16000] = b"C" * PAGE_4K
    mem[PAGE_2M : PAGE_2M + 16] = b"LARGE_2MB_HEADER"
    mem[PAGE_2M + 0x1234 : PAGE_2M + 0x1234 + 8] = b"2MB_DATA"
    mem[0x500:0x508] = b"1GB_DATA"

    return bytes(mem), pml4


class TestIntel32eLayer:
    def test_4k_2m_1g_translate_and_is_dirty(self):
        mem, pml4 = _build_intel32e_memory()
        layer = _make_layer(intel.Intel32e, mem, pml4)

        # 4 KiB pages
        assert layer._translate(0x000123) == (0x10123, PAGE_4K, "buffer")
        assert layer.translate(0x000123) == (0x10123, "buffer")
        assert layer.is_dirty(0x000123) is True
        assert layer.is_dirty(0x001123) is False

        # 2 MiB large page (PAT bit must be masked off)
        assert layer._translate(PAGE_2M + 0x1234) == (
            PAGE_2M + 0x1234,
            PAGE_2M,
            "buffer",
        )
        assert layer.translate(PAGE_2M + 0x1234) == (PAGE_2M + 0x1234, "buffer")

        # 1 GiB huge page
        assert layer._translate(PAGE_1G + 0x500) == (0x500, PAGE_1G, "buffer")
        assert layer.translate(PAGE_1G + 0x500) == (0x500, "buffer")

    def test_invalid_and_out_of_bounds_translate(self):
        mem, pml4 = _build_intel32e_memory()
        layer = _make_layer(intel.Intel32e, mem, pml4)

        # Unmapped PTE raises PagedInvalidAddressException
        with pytest.raises(exceptions.PagedInvalidAddressException) as exc_info:
            layer.translate(0x002050)
        assert exc_info.value.invalid_address == 0x002050
        assert exc_info.value.invalid_bits == 12
        assert exc_info.value.entry == 0
        assert layer.translate(0x002050, ignore_errors=True) == (None, None)

        # Unmapped PML4 entry faults with 39 invalid_bits
        with pytest.raises(exceptions.PagedInvalidAddressException) as exc_info:
            layer._translate(1 << 40)
        assert exc_info.value.invalid_bits == 39

        # PTE valid, but physical frame beyond backing layer raises InvalidAddressException
        with pytest.raises(exceptions.InvalidAddressException):
            layer.translate(0x004000)
        assert layer.translate(0x004000, ignore_errors=True) == (None, None)

    def test_is_valid(self):
        mem, pml4 = _build_intel32e_memory()
        layer = _make_layer(intel.Intel32e, mem, pml4)

        # Single and multi-page contiguous valid range
        assert layer.is_valid(0x000000, 1) is True
        assert layer.is_valid(0x000000, 0) is True
        assert layer.is_valid(0x000000, 2 * PAGE_4K) is True
        assert layer.is_valid(0x000FFF, 2) is True

        # Crosses into unmapped page 0x2000
        assert layer.is_valid(0x001FFF, 2) is False
        assert layer.is_valid(0x002000, 1) is False
        assert layer.is_valid(0x002000, 0) is False

        # Valid PTE pointing beyond physical layer
        assert layer.is_valid(0x004000, 1) is False
        assert layer.is_valid(0x004000, 0) is False

        # 2 MiB large page valid across full size
        assert layer.is_valid(PAGE_2M, PAGE_2M) is True

        # 1 GiB huge page: first 6 MiB valid in buffer, past 6 MiB invalid
        assert layer.is_valid(PAGE_1G, 0x10000) is True
        assert layer.is_valid(PAGE_1G + 0x5FF000, 0x2000) is False

    def test_mapping_coalescing_and_ignore_errors(self):
        mem, pml4 = _build_intel32e_memory()
        layer = _make_layer(intel.Intel32e, mem, pml4)

        # VA 0x000000..0x002000 maps contiguously to PA 0x010000..0x012000 -> coalesced
        assert list(layer.mapping(0x000000, 2 * PAGE_4K)) == [
            (0x000000, 2 * PAGE_4K, 0x10000, 2 * PAGE_4K, "buffer")
        ]

        # Length 0 mapping
        assert list(layer.mapping(0x000100, 0)) == [(0x000100, 0, 0x10100, 0, "buffer")]
        assert list(layer.mapping(0x002000, 0, ignore_errors=True)) == []

        # Strict mapping raises on unmapped hole
        with pytest.raises(exceptions.PagedInvalidAddressException):
            list(layer.mapping(0x000000, 4 * PAGE_4K, ignore_errors=False))

        # ignore_errors=True skips unmapped VA 0x2000 and out-of-bounds VA 0x4000
        assert list(layer.mapping(0x000000, 5 * PAGE_4K, ignore_errors=True)) == [
            (0x000000, 2 * PAGE_4K, 0x10000, 2 * PAGE_4K, "buffer"),
            (0x003000, PAGE_4K, 0x15000, PAGE_4K, "buffer"),
        ]

    def test_read_pad_and_strict(self):
        mem, pml4 = _build_intel32e_memory()
        layer = _make_layer(intel.Intel32e, mem, pml4)

        # Cross-page contiguous read
        assert layer.read(0x000FFC, 8) == b"AAAABBBB"

        # Large page and huge page reads
        assert layer.read(PAGE_2M + 0x1234, 8) == b"2MB_DATA"
        assert layer.read(PAGE_1G + 0x500, 8) == b"1GB_DATA"

        # Strict read fails across hole
        with pytest.raises(exceptions.PagedInvalidAddressException):
            layer.read(0x001FFC, PAGE_4K + 8, pad=False)

        # Padded read zero-fills unmapped hole
        padded = layer.read(0x001FFC, PAGE_4K + 8, pad=True)
        assert padded == b"BBBB" + (b"\x00" * PAGE_4K) + b"CCCC"

    def test_canonicalize_and_decanonicalize(self):
        mem, pml4 = _build_intel32e_memory()
        layer = _make_layer(intel.Intel32e, mem, pml4)

        low_addr = 0x00007FFF_12345678
        assert layer.canonicalize(low_addr) == low_addr
        assert layer.decanonicalize(low_addr) == low_addr

        high_raw = 0x00008000_12345678
        high_canon = 0xFFFF8000_12345678
        assert layer.canonicalize(high_raw) == high_canon
        assert layer.decanonicalize(high_canon) == high_raw


class TestIntel32BitAndPAE:
    def test_intel_32bit_4k_and_4m(self):
        mem = bytearray(0x800000)
        pd, pt = 0x1000, 0x2000
        # PD[0] -> PT, PD[1] -> 4 MiB page at PA 0x400000
        struct.pack_into("<I", mem, pd + 0 * 4, pt | PRESENT_RW_USER)
        struct.pack_into("<I", mem, pd + 1 * 4, PAGE_4M | PRESENT_RW_USER | PS)
        struct.pack_into("<I", mem, pt + 0 * 4, 0x10000 | PRESENT_RW_USER)
        mem[0x10000:0x10008] = b"IA32_4KB"
        mem[PAGE_4M + 0x100 : PAGE_4M + 0x108] = b"IA32_4MB"

        layer = _make_layer(intel.Intel, bytes(mem), pd)
        assert layer.translate(0x000000) == (0x10000, "buffer")
        assert layer.read(0x000000, 8) == b"IA32_4KB"
        assert layer._translate(PAGE_4M + 0x100) == (PAGE_4M + 0x100, PAGE_4M, "buffer")
        assert layer.read(PAGE_4M + 0x100, 8) == b"IA32_4MB"
        assert layer.is_valid(0x001000) is False
        assert layer.canonicalize(0x12345678) == 0x12345678

    def test_intel_pae_4k_and_2m(self):
        mem = bytearray(0x400000)
        pdpt, pd, pt = 0x1000, 0x2000, 0x3000
        struct.pack_into("<Q", mem, pdpt + 0 * 8, pd | 1)
        struct.pack_into("<Q", mem, pd + 0 * 8, pt | PRESENT_RW_USER)
        struct.pack_into("<Q", mem, pd + 1 * 8, PAGE_2M | PRESENT_RW_USER | PS)
        struct.pack_into("<Q", mem, pt + 2 * 8, 0x20000 | PRESENT_RW_USER)
        mem[0x20000:0x20008] = b"PAE_4KBP"
        mem[PAGE_2M + 0x80 : PAGE_2M + 0x88] = b"PAE_2MBP"

        layer = _make_layer(intel.IntelPAE, bytes(mem), pdpt)
        assert layer.translate(0x002000) == (0x20000, "buffer")
        assert layer.read(0x002000, 8) == b"PAE_4KBP"
        assert layer._translate(PAGE_2M + 0x80) == (PAGE_2M + 0x80, PAGE_2M, "buffer")
        assert layer.read(PAGE_2M + 0x80, 8) == b"PAE_2MBP"
        assert layer.is_valid(0x000000) is False


class TestWindowsAndLinuxSubclasses:
    def test_windows_transition_and_swap_layer(self):
        mem = bytearray(0x20000)
        swap = bytearray(0x10000)
        pml4, pdpt, pd, pt = 0x1000, 0x2000, 0x3000, 0x4000
        struct.pack_into("<Q", mem, pml4, pdpt | PRESENT_RW_USER)
        struct.pack_into("<Q", mem, pdpt, pd | PRESENT_RW_USER)
        struct.pack_into("<Q", mem, pd, pt | PRESENT_RW_USER)
        # PT[0]: Windows transition page (present=0, transition=1, prototype=0)
        struct.pack_into("<Q", mem, pt + 0 * 8, 0x10000 | TRANSITION)
        # PT[1]: Windows pagefile entry (v=0, t=0, p=0, bit7=1, pagefile=0, offset=2)
        struct.pack_into("<Q", mem, pt + 1 * 8, (2 << 32) | (1 << 7))
        mem[0x10000:0x10008] = b"WINTRANS"
        swap[0x2000:0x2008] = b"WINSWAPP"

        layer = _make_layer(
            intel.WindowsIntel32e, bytes(mem), pml4, swap_memory=bytes(swap)
        )
        assert layer.translate(0x000000) == (0x10000, "buffer")
        assert layer.read(0x000000, 8) == b"WINTRANS"
        assert layer.translate(0x001000) == (0x2000, "swap0")
        assert layer.read(0x001000, 8) == b"WINSWAPP"
        assert layer.is_valid(0x000000, 2 * PAGE_4K) is True

    def test_linux_protnone_page(self):
        mem = bytearray(0x20000)
        pml4, pdpt, pd, pt = 0x1000, 0x2000, 0x3000, 0x4000
        struct.pack_into("<Q", mem, pml4, pdpt | PRESENT_RW_USER)
        struct.pack_into("<Q", mem, pdpt, pd | PRESENT_RW_USER)
        struct.pack_into("<Q", mem, pd, pt | PRESENT_RW_USER)
        # PROT_NONE entry: present=0, protnone=1, inverted PFN for PA 0x10000
        register_mask = (1 << 64) - 1
        inverted_pfn = (0x10000 ^ register_mask) & ((1 << 46) - 1) & ~0xFFF
        struct.pack_into("<Q", mem, pt + 0 * 8, inverted_pfn | PROTNONE)
        mem[0x10000:0x10008] = b"LNXPROTN"

        layer = _make_layer(intel.LinuxIntel32e, bytes(mem), pml4)
        assert layer.translate(0x000000) == (0x10000, "buffer")
        assert layer.read(0x000000, 8) == b"LNXPROTN"
        assert layer.is_valid(0x000000) is True

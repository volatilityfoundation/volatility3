"""Unit tests for Linux kallsyms address resolution across kernel versions."""

import struct
from types import SimpleNamespace
from typing import Dict, List, Optional, Tuple

import pytest

from volatility3.framework import contexts, exceptions
from volatility3.framework.layers import physical
from volatility3.framework.symbols.linux import kallsyms


class _SyntheticKernelLayer(physical.BufferDataLayer):
    """In-memory layer mapped at an arbitrary kernel virtual base address."""

    def __init__(
        self,
        context: contexts.Context,
        name: str,
        base_address: int,
        buffer: bytes,
        bits_per_register: int = 64,
        address_mask: Optional[int] = None,
        endian: str = "<",
    ) -> None:
        super().__init__(context, name, name, buffer)
        self._base_address = base_address
        self.bits_per_register = bits_per_register
        self._address_mask = (
            address_mask
            if address_mask is not None
            else ((1 << 48) - 1 if bits_per_register == 64 else 0xFFFFFFFF)
        )
        self._entry_format = f"{endian}{'Q' if bits_per_register == 64 else 'I'}"

    @property
    def address_mask(self) -> int:
        return self._address_mask

    def read(self, offset: int, length: int, pad: bool = False) -> bytes:
        buf_offset = (offset & self._address_mask) - (
            self._base_address & self._address_mask
        )
        if buf_offset < 0 or buf_offset + length > len(self._buffer):
            raise exceptions.InvalidAddressException(
                self.name, offset, "Address outside synthetic kernel buffer"
            )
        return self._buffer[buf_offset : buf_offset + length]


def _encode_uncompressed_kallsyms(
    symbols: List[Tuple[str, str]],
) -> Tuple[bytes, bytes, bytes, bytes]:
    """Build minimal identity-mapped token_table, token_index, names, and markers."""
    # Each ASCII byte 0..255 maps to a 2-byte NUL-terminated token [byte, 0].
    token_table = bytearray()
    token_index = bytearray()
    for byte_val in range(256):
        token_index.extend(struct.pack("<H", len(token_table)))
        token_table.extend(bytes([byte_val, 0]))

    names = bytearray()
    markers = bytearray()
    for idx, (sym_type, sym_name) in enumerate(symbols):
        if idx % 256 == 0:
            markers.extend(struct.pack("<I", len(names)))
        encoded = (sym_type + sym_name).encode("ascii")
        assert len(encoded) < 0x80
        names.append(len(encoded))
        names.extend(encoded)

    return bytes(token_table), bytes(token_index), bytes(names), bytes(markers)


def _build_kallsyms_fixture(
    *,
    base_address: int,
    bits_per_register: int,
    address_mask: int,
    symbols: List[Tuple[str, str, int]],
    stext: int,
    etext: int,
    end: int,
    mode: str,
    relative_base_value: Optional[int] = None,
    canonical_offsets_address: bool = False,
) -> Tuple[kallsyms.Kallsyms, kallsyms.KASConfig, _SyntheticKernelLayer]:
    """Create a Kallsyms instance backed by a synthetic kernel memory buffer.

    Modes:
        - "v7_pc_relative": Linux >= 7.0 without kallsyms_relative_base (place-relative)
        - "v7_direct_u32": Linux >= 7.0 non-relocatable 32-bit (direct u32 in offsets)
        - "pre7_relative_base": Linux 4.6..6.19 with kallsyms_relative_base
        - "pre46_addresses": Linux < 4.6 with kallsyms_addresses[]
    """
    buf = bytearray(0x4000)

    def place(offset: int, data: bytes) -> int:
        buf[offset : offset + len(data)] = data
        return base_address + offset

    token_table, token_index, names, markers = _encode_uncompressed_kallsyms(
        [(sym_type, sym_name) for sym_type, sym_name, _ in symbols]
    )

    num_syms_addr = place(0x000, struct.pack("<I", len(symbols)))
    token_table_addr = place(0x100, token_table)
    token_index_addr = place(0x400, token_index)
    names_addr = place(0x700, names)
    markers_addr = place(0xB00, markers)

    offsets_addr = None
    relative_base_addr = None
    addresses_addr = None

    if mode == "v7_pc_relative":
        offsets_offset = 0x1000
        offsets_addr = base_address + offsets_offset
        for idx, (_, _, addr) in enumerate(symbols):
            entry_ptr = offsets_addr + idx * 4
            delta = (addr - entry_ptr) & 0xFFFFFFFF
            if delta >= 0x80000000:
                delta -= 0x100000000
            struct.pack_into("<i", buf, offsets_offset + idx * 4, delta)
    elif mode == "v7_direct_u32":
        offsets_offset = 0x1000
        offsets_addr = base_address + offsets_offset
        for idx, (_, _, addr) in enumerate(symbols):
            struct.pack_into("<I", buf, offsets_offset + idx * 4, addr & 0xFFFFFFFF)
    elif mode == "pre7_relative_base":
        assert relative_base_value is not None
        long_fmt = "<Q" if bits_per_register == 64 else "<I"
        relative_base_addr = place(0x020, struct.pack(long_fmt, relative_base_value))
        offsets_offset = 0x1000
        offsets_addr = base_address + offsets_offset
        for idx, (_, _, raw_entry) in enumerate(symbols):
            struct.pack_into("<i", buf, offsets_offset + idx * 4, raw_entry)
    elif mode == "pre46_addresses":
        long_fmt = "<Q" if bits_per_register == 64 else "<I"
        long_size = 8 if bits_per_register == 64 else 4
        addresses_offset = 0x1000
        addresses_addr = base_address + addresses_offset
        for idx, (_, _, addr) in enumerate(symbols):
            struct.pack_into(long_fmt, buf, addresses_offset + idx * long_size, addr)
    else:
        raise ValueError(f"Unknown mode: {mode}")

    mask = address_mask
    num_syms_addr &= mask
    token_table_addr &= mask
    token_index_addr &= mask
    names_addr &= mask
    markers_addr &= mask
    if offsets_addr is not None and not canonical_offsets_address:
        offsets_addr &= mask
    if relative_base_addr is not None:
        relative_base_addr &= mask
    if addresses_addr is not None:
        addresses_addr &= mask
    stext &= mask
    etext &= mask
    end &= mask

    context = contexts.Context()
    layer = _SyntheticKernelLayer(
        context=context,
        name="kernel_layer",
        base_address=base_address,
        buffer=bytes(buf),
        bits_per_register=bits_per_register,
        address_mask=address_mask,
    )
    context.layers.add_layer(layer)

    kas_config = kallsyms.KASConfig(
        num_syms_address=num_syms_addr,
        names_address=names_addr,
        token_table_address=token_table_addr,
        token_index_address=token_index_addr,
        offsets_address=offsets_addr,
        relative_base_address=relative_base_addr,
        _stext=stext,
        markers_address=markers_addr,
        addresses_address=addresses_addr,
        _etext=etext,
        _end=end,
        num_syms_type_size=4,
        markers_type_size=4,
        kernel_symbol_size=12,
    )

    kas = kallsyms.Kallsyms(
        context=context,
        layer_name="kernel_layer",
        module_name="vmlinux",
        kas_config=kas_config,
    )
    return kas, kas_config, layer


@pytest.mark.parametrize(
    "canonical_offsets_address",
    [False, True],
    ids=["masked-offsets-address", "canonical-offsets-address"],
)
def test_v7_64bit_place_relative_offsets(canonical_offsets_address):
    """Linux >= 7.0 (64-bit) decodes negative, zero, and positive place-relative offsets."""
    mask = (1 << 48) - 1
    # Place kallsyms_offsets at 0xffffffff92801000 (.rodata), between .text and .data.
    rodata_base = 0xFFFFFFFF92800000
    offsets_addr = rodata_base + 0x1000

    stext = 0xFFFFFFFF91000000
    do_syscall = 0xFFFFFFFF91001234
    etext = 0xFFFFFFFF92000000
    at_entry_2 = offsets_addr + 2 * 4  # zero offset
    bss_sym = 0xFFFFFFFF93400080  # positive offset (after kallsyms_offsets)
    end = 0xFFFFFFFF93500000

    symbols = [
        ("T", "_stext", stext),
        ("T", "do_syscall_64", do_syscall),
        ("R", "sym_at_offset_entry", at_entry_2),
        ("B", "init_task", bss_sym),
    ]

    kas, _, _ = _build_kallsyms_fixture(
        base_address=rodata_base,
        bits_per_register=64,
        address_mask=mask,
        symbols=symbols,
        stext=stext,
        etext=etext,
        end=end,
        mode="v7_pc_relative",
        canonical_offsets_address=canonical_offsets_address,
    )

    assert kas._get_symbol_address_by_index(0) == (stext & mask)
    assert kas._get_symbol_address_by_index(1) == (do_syscall & mask)
    assert kas._get_symbol_address_by_index(2) == (at_entry_2 & mask)
    assert kas._get_symbol_address_by_index(3) == (bss_sym & mask)

    core_syms = list(kas.get_core_symbols())
    assert [(s.name, s.type, s.address) for s in core_syms] == [
        ("_stext", "T", stext & mask),
        ("do_syscall_64", "T", do_syscall & mask),
        ("sym_at_offset_entry", "R", at_entry_2 & mask),
        ("init_task", "B", bss_sym & mask),
    ]

    found = kas.core_lookup_address(do_syscall + 0x10)
    assert found is not None
    assert found.name == "do_syscall_64"
    assert found.address == (do_syscall & mask)


def test_v7_32bit_relocatable_place_relative_offsets():
    """Linux >= 7.0 on 32-bit relocatable kernels uses place-relative offsets."""
    mask = 0xFFFFFFFF
    rodata_base = 0xC1A00000
    stext = 0xC1000000
    do_syscall = 0xC1002000
    etext = 0xC1800000
    data_sym = 0xC1C00400
    end = 0xC2000000

    symbols = [
        ("T", "_stext", stext),
        ("T", "do_int80_syscall_32", do_syscall),
        ("D", "init_task", data_sym),
    ]

    kas, _, _ = _build_kallsyms_fixture(
        base_address=rodata_base,
        bits_per_register=32,
        address_mask=mask,
        symbols=symbols,
        stext=stext,
        etext=etext,
        end=end,
        mode="v7_pc_relative",
    )

    assert kas._get_symbol_address_by_index(0) == stext
    assert kas._get_symbol_address_by_index(1) == do_syscall
    assert kas._get_symbol_address_by_index(2) == data_sym

    found = kas.core_lookup_address(do_syscall + 0x4)
    assert found is not None
    assert found.name == "do_int80_syscall_32"
    assert found.address == do_syscall


def test_v7_32bit_non_relocatable_direct_u32_offsets():
    """Linux >= 7.0 on 32-bit non-relocatable kernels stores direct u32 addresses."""
    mask = 0xFFFFFFFF
    rodata_base = 0xC0A00000
    stext = 0xC0100000
    do_syscall = 0xC0104000
    etext = 0xC0800000
    data_sym = 0xC0D00200
    end = 0xC1000000

    symbols = [
        ("T", "_stext", stext),
        ("T", "sys_call_table", do_syscall),
        ("D", "init_task", data_sym),
    ]

    kas, _, _ = _build_kallsyms_fixture(
        base_address=rodata_base,
        bits_per_register=32,
        address_mask=mask,
        symbols=symbols,
        stext=stext,
        etext=etext,
        end=end,
        mode="v7_direct_u32",
    )

    assert kas._get_symbol_address_by_index(0) == stext
    assert kas._get_symbol_address_by_index(1) == do_syscall
    assert kas._get_symbol_address_by_index(2) == data_sym

    core_syms = list(kas.get_core_symbols())
    assert [(s.name, s.address) for s in core_syms] == [
        ("_stext", stext),
        ("sys_call_table", do_syscall),
        ("init_task", data_sym),
    ]

    found = kas.core_lookup_address(do_syscall + 0x8)
    assert found is not None
    assert found.name == "sys_call_table"
    assert found.address == do_syscall


def test_pre7_relative_base_negative_and_positive_offsets():
    """Kernels 4.6..6.19 with kallsyms_relative_base keep existing decoding."""
    mask = (1 << 48) - 1
    rodata_base = 0xFFFFFFFF82000000
    relative_base = 0xFFFFFFFF81000000
    stext = 0xFFFFFFFF81000000
    etext = 0xFFFFFFFF81800000
    end = 0xFFFFFFFF83000000

    # Under CONFIG_KALLSYMS_ABSOLUTE_PERCPU=y:
    # - non-negative entries are absolute per-CPU offsets
    # - negative entries decode as relative_base - 1 - offset
    percpu_offset = 0x00012340
    stext_entry = -1  # relative_base - 1 - (-1) == relative_base
    func_offset = 0x4560
    func_entry = -(
        func_offset + 1
    )  # relative_base - 1 - (-(0x4561)) == relative_base + 0x4560

    symbols = [
        ("D", "__per_cpu_start", percpu_offset),
        ("T", "_stext", stext_entry),
        ("T", "do_select", func_entry),
    ]

    kas, _, _ = _build_kallsyms_fixture(
        base_address=rodata_base,
        bits_per_register=64,
        address_mask=mask,
        symbols=symbols,
        stext=stext,
        etext=etext,
        end=end,
        mode="pre7_relative_base",
        relative_base_value=relative_base,
    )

    assert kas._get_symbol_address_by_index(0) == percpu_offset
    assert kas._get_symbol_address_by_index(1) == (relative_base & mask)
    assert kas._get_symbol_address_by_index(2) == ((relative_base + func_offset) & mask)

    found = kas.core_lookup_address((relative_base + func_offset + 0x10) & mask)
    assert found is not None
    assert found.name == "do_select"
    assert found.address == ((relative_base + func_offset) & mask)


def test_pre46_addresses_array():
    """Kernels < 4.6 without kallsyms_offsets decode kallsyms_addresses[] directly."""
    mask = (1 << 48) - 1
    rodata_base = 0xFFFFFFFF82000000
    stext = 0xFFFFFFFF81000000
    func_addr = 0xFFFFFFFF81002200
    etext = 0xFFFFFFFF81800000
    end = 0xFFFFFFFF83000000

    symbols = [
        ("T", "_stext", stext),
        ("T", "schedule", func_addr),
    ]

    kas, _, _ = _build_kallsyms_fixture(
        base_address=rodata_base,
        bits_per_register=64,
        address_mask=mask,
        symbols=symbols,
        stext=stext,
        etext=etext,
        end=end,
        mode="pre46_addresses",
    )

    assert kas._get_symbol_address_by_index(0) == (stext & mask)
    assert kas._get_symbol_address_by_index(1) == (func_addr & mask)


def test_v7_unreadable_offset_returns_none():
    """Unreadable kallsyms_offsets entries return None instead of raising."""
    mask = (1 << 48) - 1
    rodata_base = 0xFFFFFFFF92800000
    stext = 0xFFFFFFFF91000000
    etext = 0xFFFFFFFF92000000
    end = 0xFFFFFFFF93000000

    kas, _, _ = _build_kallsyms_fixture(
        base_address=rodata_base,
        bits_per_register=64,
        address_mask=mask,
        symbols=[("T", "_stext", stext)],
        stext=stext,
        etext=etext,
        end=end,
        mode="v7_pc_relative",
    )

    # Index far past the end of the synthetic buffer triggers InvalidAddressException
    assert kas._get_symbol_address_by_index(0x10000) is None


def test_kas_config_new_from_isf_without_relative_base():
    """KASConfig.new_from_isf sets relative_base_address=None on Linux >= 7.0."""
    kaslr_shift = 0x10000000
    symbol_addrs: Dict[str, int] = {
        "kallsyms_num_syms": 0xFFFF82000000,
        "kallsyms_names": 0xFFFF82000100,
        "kallsyms_token_table": 0xFFFF82000200,
        "kallsyms_token_index": 0xFFFF82000300,
        "kallsyms_offsets": 0xFFFF82001000,
        "kallsyms_markers": 0xFFFF82002000,
        "_stext": 0xFFFF81000000,
        "_etext": 0xFFFF81800000,
        "_end": 0xFFFF83000000,
    }

    fake_vmlinux = SimpleNamespace(
        has_symbol=lambda name: name in symbol_addrs,
        get_symbol=lambda name: SimpleNamespace(
            address=symbol_addrs[name],
            type=SimpleNamespace(size=4),
        ),
        get_type=lambda name: SimpleNamespace(size=12),
    )
    fake_layer = SimpleNamespace(config={"kernel_virtual_offset": kaslr_shift})
    fake_context = SimpleNamespace(
        modules={"vmlinux": fake_vmlinux},
        layers={"kernel_layer": fake_layer},
    )

    config = kallsyms.KASConfig.new_from_isf(fake_context, "kernel_layer", "vmlinux")
    assert config.relative_base_address is None
    assert config.offsets_address == symbol_addrs["kallsyms_offsets"] + kaslr_shift
    assert config._stext == symbol_addrs["_stext"] + kaslr_shift


def test_v7_32bit_non_relocatable_without_stext_entry():
    """32-bit non-relocatable detection falls back to [_stext, _etext) range check."""
    mask = 0xFFFFFFFF
    rodata_base = 0xC0A00000
    stext = 0xC0100000
    etext = 0xC0800000
    end = 0xC1000000

    symbols = [
        ("T", "func_a", 0xC0101000),
        ("T", "func_b", 0xC0102000),
    ]

    kas, _, _ = _build_kallsyms_fixture(
        base_address=rodata_base,
        bits_per_register=32,
        address_mask=mask,
        symbols=symbols,
        stext=stext,
        etext=etext,
        end=end,
        mode="v7_direct_u32",
    )

    assert kas._get_symbol_address_by_index(0) == 0xC0101000
    assert kas._get_symbol_address_by_index(1) == 0xC0102000


def test_pre7_unreadable_relative_base_returns_none():
    """Pre-7.0 kernels with an unreadable kallsyms_relative_base return None safely."""
    mask = (1 << 48) - 1
    rodata_base = 0xFFFFFFFF82000000
    stext = 0xFFFFFFFF81000000
    etext = 0xFFFFFFFF81800000
    end = 0xFFFFFFFF83000000

    kas, kas_config, _ = _build_kallsyms_fixture(
        base_address=rodata_base,
        bits_per_register=64,
        address_mask=mask,
        symbols=[("T", "_stext", -1)],
        stext=stext,
        etext=etext,
        end=end,
        mode="pre7_relative_base",
        relative_base_value=stext,
    )

    # Point relative_base_address outside the synthetic buffer and re-bootstrap
    kas_config.relative_base_address = (rodata_base + 0x50000) & mask
    kas_unreadable = kallsyms.Kallsyms(
        context=kas._context,
        layer_name="kernel_layer",
        module_name="vmlinux",
        kas_config=kas_config,
    )

    assert kas_unreadable._get_symbol_address_by_index(0) is None

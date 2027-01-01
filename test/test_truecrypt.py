# This file is Copyright 2027 Volatility Foundation and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#

import logging
import struct
from typing import Tuple

import pytest

from volatility3.framework import contexts
from volatility3.framework.interfaces import configuration
from volatility3.framework.layers import physical
from volatility3.plugins.windows import truecrypt

MODULE_BASE = 0x1000
DATA_RVA = 0x1000
TRUECRYPT_LOGGER = "volatility3.plugins.windows.truecrypt"


def _build_pe_with_data_section(data: bytes, virtual_size: int) -> bytes:
    """Build a minimal mapped PE32+ image containing a single .data section."""
    image_size = max(DATA_RVA + len(data), DATA_RVA + 0x1000)
    image = bytearray(image_size)

    # IMAGE_DOS_HEADER
    image[0:2] = b"MZ"
    nt_header = 0x80
    struct.pack_into("<I", image, 0x3C, nt_header)

    # IMAGE_NT_HEADERS64
    image[nt_header : nt_header + 4] = b"PE\x00\x00"
    struct.pack_into("<H", image, nt_header + 4, 0x8664)  # Machine: AMD64
    struct.pack_into("<H", image, nt_header + 6, 1)  # NumberOfSections
    optional_header = nt_header + 0x18
    optional_header_size = 0xF0
    struct.pack_into("<H", image, nt_header + 0x14, optional_header_size)
    struct.pack_into("<H", image, optional_header, 0x20B)  # PE32+ magic

    # IMAGE_SECTION_HEADER for .data
    section = optional_header + optional_header_size
    image[section : section + 8] = b".data\x00\x00\x00"
    struct.pack_into("<I", image, section + 8, virtual_size)  # Misc.VirtualSize
    struct.pack_into("<I", image, section + 12, DATA_RVA)  # VirtualAddress
    struct.pack_into("<I", image, section + 16, len(data))  # SizeOfRawData
    struct.pack_into("<I", image, section + 20, DATA_RVA)  # PointerToRawData

    image[DATA_RVA : DATA_RVA + len(data)] = data
    return bytes(image)


def _make_plugin(image: bytes, min_length: int = 5) -> Tuple[truecrypt.Passphrase, str]:
    context = contexts.Context()
    layer_name = "memory"
    buf = b"\x00" * MODULE_BASE + image
    layer = physical.BufferDataLayer(context, "config.memory", layer_name, buf)
    context.layers.add_layer(layer)
    config_path = "plugins.Passphrase"
    context.config[f"{config_path}.min-length"] = min_length
    plugin = object.__new__(truecrypt.Passphrase)
    configuration.ConfigurableInterface.__init__(plugin, context, config_path)
    return plugin, layer_name


def _password_entry(password: bytes) -> bytes:
    """TrueCrypt Password struct prefix: int32 length, ASCII bytes, NUL, 3 zero pad bytes."""
    return struct.pack("<i", len(password)) + password + b"\x00" + b"\x00\x00\x00"


def test_scan_module_aligned_data_section(caplog):
    entry = _password_entry(b"superman")
    image = _build_pe_with_data_section(entry, virtual_size=len(entry))
    plugin, layer_name = _make_plugin(image)

    with caplog.at_level(logging.DEBUG, logger=TRUECRYPT_LOGGER):
        results = list(plugin.scan_module(MODULE_BASE, layer_name))

    assert results == [(MODULE_BASE + DATA_RVA + 4, "superman")]
    assert "not DWORD-aligned" not in caplog.text


@pytest.mark.parametrize("trailing", [1, 2, 3])
def test_scan_module_unaligned_data_section(trailing: int, caplog):
    entry = _password_entry(b"superman") + (b"\x01" * trailing)
    image = _build_pe_with_data_section(entry, virtual_size=len(entry))
    plugin, layer_name = _make_plugin(image)

    with caplog.at_level(logging.DEBUG, logger=TRUECRYPT_LOGGER):
        results = list(plugin.scan_module(MODULE_BASE, layer_name))

    assert results == [(MODULE_BASE + DATA_RVA + 4, "superman")]
    assert (
        f"PE data section size ({len(entry)} bytes) is not DWORD-aligned; "
        f"ignoring {trailing} trailing byte(s)."
    ) in caplog.text


@pytest.mark.parametrize("virtual_size", [0, 1, 2, 3])
def test_scan_module_tiny_data_section(virtual_size: int, caplog):
    entry = _password_entry(b"superman")
    image = _build_pe_with_data_section(entry, virtual_size=virtual_size)
    plugin, layer_name = _make_plugin(image)

    with caplog.at_level(logging.DEBUG, logger=TRUECRYPT_LOGGER):
        results = list(plugin.scan_module(MODULE_BASE, layer_name))

    assert results == []
    if virtual_size:
        assert (
            f"PE data section size ({virtual_size} bytes) is not DWORD-aligned; "
            f"ignoring {virtual_size} trailing byte(s)."
        ) in caplog.text
    else:
        assert "not DWORD-aligned" not in caplog.text

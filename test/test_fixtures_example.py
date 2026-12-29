"""Examples of using the shared fixtures; they also check the fixtures themselves."""

import pytest

from volatility3.framework import exceptions
from volatility3.plugins import banners

BANNER = b"Linux version 5.15.0-91-generic (buildd@lcy02) #101-Ubuntu SMP"


def test_buffer_layer_reads_back_data(context, buffer_layer):
    name = buffer_layer(b"hello world")
    assert context.layers[name].read(6, 5) == b"world"


def test_intel_layer_translates_virtual_addresses(context, intel_layer):
    kernel = 0xFFFF800000001000
    name = intel_layer({0x400000: b"user data", kernel: b"kernel data"})
    layer = context.layers[name]
    assert layer.read(0x400000, 9) == b"user data"
    assert layer.read(kernel, 11) == b"kernel data"
    assert layer.is_valid(kernel)
    assert not layer.is_valid(0x500000)
    with pytest.raises(exceptions.InvalidAddressException):
        layer.read(0x500000, 1)


def test_intel_layer_data_spanning_pages(context, intel_layer):
    data = bytes(range(256)) * 20  # 5120 bytes, crossing a page boundary
    layer = context.layers[intel_layer({0x7FFFF000 + 0xF00: data})]
    assert layer.read(0x7FFFF000 + 0xF00, len(data)) == data


def test_symbol_table_and_module_build_objects(
    context, buffer_layer, symbol_table, module
):
    """A synthetic two-node linked list, read through the object system."""
    node = {
        "kind": "struct",
        "size": 16,
        "fields": {
            "value": {"offset": 0, "type": {"kind": "base", "name": "int"}},
            "next": {
                "offset": 8,
                "type": {
                    "kind": "pointer",
                    "subtype": {"kind": "struct", "name": "node"},
                },
            },
        },
    }
    table = symbol_table(
        "test_symbols", user_types={"node": node}, symbols={"head": {"address": 0}}
    )
    first = (7).to_bytes(4, "little") + bytes(4) + (16).to_bytes(8, "little")
    second = (9).to_bytes(4, "little") + bytes(4) + bytes(8)
    layer = buffer_layer(first + second, name="memory")
    kernel = module(table, layer)
    head = kernel.object(object_type="node", offset=0)
    assert head.value == 7
    assert head.next.dereference().value == 9
    assert kernel.get_symbol("head").address == 0


def test_plugin_runner_with_banners(context, buffer_layer, plugin_runner):
    """Banners scans the primary layer for kernel version strings."""
    # The plugin reads 0xFFF bytes from each match, so the buffer must extend that far
    data = b"\x00" * 0x100 + BANNER + b"\x00" * 0x1000
    layer = buffer_layer(data, name="primary")
    result = plugin_runner(banners.Banners, primary=layer)
    assert result.column_names == ["Offset", "Banner"]
    assert result.rows[0].values["Offset"] == 0x100
    assert result.rows[0].values["Banner"] == BANNER.decode()


def test_plugin_runner_reports_unsatisfied_requirements(plugin_runner):
    with pytest.raises(exceptions.UnsatisfiedException):
        plugin_runner(banners.Banners)


def test_file_handler_collects_written_files(context, file_handler):
    with file_handler("dump.bin") as handle:
        handle.write(b"abc")
    assert file_handler.files == {"dump.bin": b"abc"}

"""Shared pytest configuration and fixtures for the Volatility 3 tests.

This is contains useful fixtures for testing in volatility3.  It keeps the existing
command line options and the ``image`` parameterisation used by the image-based
tests, and adds fixtures for writing tests that need no memory image.

Tests import plugins as ``from volatility3.plugins import banners``; importing a
plugin through ``volatility3.framework.plugins.<name>`` raises a warning.
"""

import dataclasses
import io
import json
import os
import pathlib
import struct
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple, Type

import pytest

from volatility3.framework import contexts, interfaces, plugins
from volatility3.framework.layers import intel, physical
from volatility3.framework.symbols import intermed


# ---------------------------------------------------------------------------
# Command line options and image parameterisation (as in the current conftest)
# ---------------------------------------------------------------------------


def pytest_addoption(parser):
    parser.addoption(
        "--volatility",
        action="store",
        default=None,
        help="path to the volatility script (needed by image-based tests only)",
    )

    parser.addoption(
        "--python",
        action="store",
        default="python3",
        help="The name of the interpreter to use when running the volatility script",
    )

    parser.addoption(
        "--image", action="append", default=[], help="path to an image to test"
    )

    parser.addoption(
        "--image-dir",
        action="append",
        default=[],
        help="path to a directory containing images to test",
    )


def pytest_generate_tests(metafunc):
    """Parameterize tests based on image names"""

    images = metafunc.config.getoption("image").copy()
    for image_dir in metafunc.config.getoption("image_dir"):
        images += [
            os.path.join(image_dir, dir_name) for dir_name in os.listdir(image_dir)
        ]

    # tests with "image" parameter are run against image
    if "image" in metafunc.fixturenames:
        filtered_images = []
        ids = []
        for image in images:
            image_base = os.path.basename(image)
            test_name = metafunc.definition.originalname
            if test_name.startswith("test_windows_") and not image_base.startswith(
                "win-"
            ):
                continue
            elif test_name.startswith("test_linux_") and not image_base.startswith(
                "linux-"
            ):
                continue
            elif test_name.startswith("test_mac_") and not image_base.startswith(
                "mac-"
            ):
                continue

            filtered_images.append(image)
            ids.append(image_base)

        metafunc.parametrize(
            "image",
            filtered_images,
            ids=ids,
        )


@pytest.fixture
def volatility(request):
    value = request.config.getoption("--volatility")
    if value is None:
        pytest.fail("This test needs --volatility=<path to vol.py or volshell.py>")
    return value


@pytest.fixture
def python(request):
    return request.config.getoption("--python")


# ---------------------------------------------------------------------------
# Contexts and layers
# ---------------------------------------------------------------------------

PAGE_SIZE = 0x1000
_PRESENT_WRITABLE_USER = 0x7
_FRAME_MASK = 0x000FFFFFFFFFF000


@pytest.fixture
def context() -> interfaces.context.ContextInterface:
    """A new, empty context."""
    return contexts.Context()


@pytest.fixture
def buffer_layer(context) -> Callable[..., str]:
    """Factory: add a layer backed by bytes and return its name.

    ``buffer_layer(b"...", name="memory_layer")``
    """

    def make(data: bytes, name: str = "memory_layer") -> str:
        context.add_layer(physical.BufferDataLayer(context, "test.buffer", name, data))
        return name

    return make


class _PageTables:
    """Builds 4-level (x86-64) page tables for 4 KB pages in a bytearray.

    The PML4 is at physical address 0.  Tables and data pages are allocated
    after it, in order.  Every entry is present, writable and user.
    """

    def __init__(self) -> None:
        self.memory = bytearray(PAGE_SIZE)
        self._frames: Dict[int, int] = {}  # virtual page base -> physical address

    def _allocate(self) -> int:
        address = len(self.memory)
        self.memory.extend(bytes(PAGE_SIZE))
        return address

    def _map_page(self, virtual_page: int) -> int:
        if virtual_page in self._frames:
            return self._frames[virtual_page]
        table = 0
        for shift in (39, 30, 21):
            slot = table + 8 * ((virtual_page >> shift) & 0x1FF)
            (entry,) = struct.unpack_from("<Q", self.memory, slot)
            if not entry & 1:
                entry = self._allocate() | _PRESENT_WRITABLE_USER
                struct.pack_into("<Q", self.memory, slot, entry)
            table = entry & _FRAME_MASK
        frame = self._allocate()
        slot = table + 8 * ((virtual_page >> 12) & 0x1FF)
        struct.pack_into("<Q", self.memory, slot, frame | _PRESENT_WRITABLE_USER)
        self._frames[virtual_page] = frame
        return frame

    def write(self, virtual: int, data: bytes) -> None:
        position = 0
        while position < len(data):
            address = virtual + position
            page = address & ~(PAGE_SIZE - 1)
            offset = address - page
            count = min(PAGE_SIZE - offset, len(data) - position)
            frame = self._map_page(page)
            self.memory[frame + offset : frame + offset + count] = data[
                position : position + count
            ]
            position += count


@pytest.fixture
def intel_layer(context) -> Callable[..., str]:
    """Factory: an x86-64 virtual layer over a generated physical layer.

    ``intel_layer({0x400000: b"code", 0xFFFF800000001000: b"kernel"})`` maps each
    value at its virtual address (4 KB pages, unmapped elsewhere) and returns the
    virtual layer's name, ``"primary"`` by default.  The physical layer is named
    ``"memory_layer"`` and is reachable as ``layer.config["memory_layer"]``, as in a
    real image.
    """

    def make(
        mappings: Mapping[int, bytes],
        name: str = "primary",
        memory_layer_name: str = "memory_layer",
    ) -> str:
        tables = _PageTables()
        for virtual, data in mappings.items():
            tables.write(virtual, data)
        context.add_layer(
            physical.BufferDataLayer(
                context, "test.physical", memory_layer_name, bytes(tables.memory)
            )
        )
        config_path = f"test.{name}"
        context.config[f"{config_path}.memory_layer"] = memory_layer_name
        context.config[f"{config_path}.page_map_offset"] = 0
        context.add_layer(intel.Intel32e(context, config_path, name))
        return name

    return make


# ---------------------------------------------------------------------------
# Symbol tables and modules
# ---------------------------------------------------------------------------

_BASE_TYPES = {
    "void": {"endian": "little", "kind": "void", "signed": True, "size": 0},
    "char": {"endian": "little", "kind": "char", "signed": True, "size": 1},
    "unsigned char": {"endian": "little", "kind": "char", "signed": False, "size": 1},
    "short": {"endian": "little", "kind": "int", "signed": True, "size": 2},
    "unsigned short": {"endian": "little", "kind": "int", "signed": False, "size": 2},
    "int": {"endian": "little", "kind": "int", "signed": True, "size": 4},
    "unsigned int": {"endian": "little", "kind": "int", "signed": False, "size": 4},
    "long long": {"endian": "little", "kind": "int", "signed": True, "size": 8},
    "unsigned long long": {
        "endian": "little",
        "kind": "int",
        "signed": False,
        "size": 8,
    },
    "pointer": {"endian": "little", "kind": "int", "signed": False, "size": 8},
}


@pytest.fixture
def symbol_table(context, tmp_path) -> Callable[..., str]:
    """Factory: build a small symbol table (ISF) in memory and return its name.

    The base types are little-endian with 64-bit pointers.  Describe structures in
    ISF form::

        symbol_table(
            "test_symbols",
            user_types={
                "node": {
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
            },
            symbols={"head": {"address": 0x1000}},
        )

    Objects are then created with ``context.object("test_symbols!node", layer, offset)``.
    """

    def make(
        name: str = "test_symbols",
        user_types: Optional[Mapping[str, Any]] = None,
        symbols: Optional[Mapping[str, Any]] = None,
        enums: Optional[Mapping[str, Any]] = None,
    ) -> str:
        isf = {
            "metadata": {
                "format": "6.2.0",
                "producer": {"name": "volatility3-tests", "version": "0.0.1"},
            },
            "base_types": _BASE_TYPES,
            "user_types": dict(user_types or {}),
            "symbols": dict(symbols or {}),
            "enums": dict(enums or {}),
        }
        path = pathlib.Path(tmp_path) / f"{name}.json"
        path.write_text(json.dumps(isf))
        context.symbol_space.append(
            intermed.IntermediateSymbolTable(
                context,
                f"test.symbols.{name}",
                name,
                isf_url=path.as_uri(),
            )
        )
        return name

    return make


@pytest.fixture
def module(context) -> Callable[..., interfaces.context.ModuleInterface]:
    """Factory: a module (symbol table plus layer plus offset) registered in the context.

    The module takes the symbol table's name.  Plugins that need the usual kernel
    module can be pointed at it with ``plugin_runner(Plugin, kernel=name)``.
    """

    def make(
        symbol_table_name: str, layer_name: str, offset: int = 0
    ) -> interfaces.context.ModuleInterface:
        return context.module(symbol_table_name, layer_name, offset)

    return make


# ---------------------------------------------------------------------------
# Running plugins
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class Row:
    """One TreeGrid row: its depth, and its values keyed by column name."""

    depth: int
    values: Dict[str, Any]


@dataclasses.dataclass
class PluginResult:
    """The columns and rows a plugin produced, with absent values left as they are."""

    columns: List[Tuple[str, type]]
    rows: List[Row]

    @property
    def column_names(self) -> List[str]:
        return [name for name, _ in self.columns]

    def column(self, name: str) -> List[Any]:
        """All values of one column, in row order."""
        return [row.values[name] for row in self.rows]

    def dicts(self) -> List[Dict[str, Any]]:
        return [row.values for row in self.rows]


class InMemoryFileHandler(interfaces.plugins.FileHandlerInterface):
    """Collects what a plugin writes with ``self.open()`` instead of using the disk.

    Subclasses created by the ``file_handler`` fixture each have their own ``files``
    dict, filled when a file is closed.
    """

    files: Dict[str, bytes] = {}

    def __init__(self, filename: str) -> None:
        super().__init__(filename)
        self._buffer = io.BytesIO()

    def writable(self) -> bool:
        return True

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def write(self, data) -> int:
        return self._buffer.write(data)

    def read(self, size: int = -1) -> bytes:
        return self._buffer.read(size)

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        return self._buffer.seek(offset, whence)

    def tell(self) -> int:
        return self._buffer.tell()

    def close(self) -> None:
        if not self.closed:
            type(self).files[self.preferred_filename] = self._buffer.getvalue()
        super().close()


@pytest.fixture
def file_handler() -> Type[InMemoryFileHandler]:
    """A file handler class that keeps files in ``file_handler.files`` (name -> bytes)."""

    class Handler(InMemoryFileHandler):
        files: Dict[str, bytes] = {}

    return Handler


@pytest.fixture
def plugin_runner(context, file_handler) -> Callable[..., PluginResult]:
    """Factory: construct a plugin as the CLI does, run it and collect its rows.

    ``plugin_runner(Banners, primary="primary")`` sets each keyword as the plugin's
    configuration value, checks the plugin's requirements (raising
    ``UnsatisfiedException`` if any is missing) and runs it.  Automagic is not run,
    so every requirement must be supplied.  Files the plugin opens with
    ``self.open()`` end up in the ``file_handler`` fixture.
    """

    def run(
        plugin_class: Type[interfaces.plugins.PluginInterface], **options: Any
    ) -> PluginResult:
        base_path = "plugins"
        plugin_path = interfaces.configuration.path_join(
            base_path, plugin_class.__name__
        )
        for key, value in options.items():
            context.config[interfaces.configuration.path_join(plugin_path, key)] = value
        plugin = plugins.construct_plugin(
            context, [], plugin_class, base_path, None, file_handler
        )
        grid = plugin.run()
        names = [column.name for column in grid.columns]
        collected: List[Row] = []

        def visitor(node, accumulator):
            collected.append(Row(node.path_depth, dict(zip(names, node.values))))
            return accumulator

        grid.populate(visitor, None)
        return PluginResult([(c.name, c.type) for c in grid.columns], collected)

    return run

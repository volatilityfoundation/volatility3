"""PdbMultiStreamFormat must bound stream directory allocations to the PDB size."""

import struct

import pytest

from volatility3.framework import contexts
from volatility3.framework.layers import msf, physical

_BIG_MSF_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
_MSF2_MAGIC = b"Microsoft C/C++ program database 2.00\r\n\x1aJG\x00\x00"


def _build_big_msf(
    page_size: int,
    stream_info_size: int,
    root_bytes: bytes,
    extra_pages: int = 0,
    stream_pages: dict = None,
) -> bytes:
    """Construct a minimal MSF 7.00 image with page 1 as root_index and page 2 as root."""
    total_pages = 3 + extra_pages
    buf = bytearray(page_size * total_pages)
    buf[0 : len(_BIG_MSF_MAGIC)] = _BIG_MSF_MAGIC
    struct.pack_into("<I", buf, 32, page_size)
    struct.pack_into("<I", buf, 36, 1)
    struct.pack_into("<I", buf, 40, total_pages)
    struct.pack_into("<i", buf, 44, stream_info_size)
    struct.pack_into("<I", buf, 48, 0)
    struct.pack_into("<I", buf, 52, 1)  # root_index[0] -> page 1
    struct.pack_into("<I", buf, page_size, 2)  # root_pages[0] -> page 2
    buf[page_size * 2 : page_size * 2 + len(root_bytes)] = root_bytes
    if stream_pages:
        for page_index, payload in stream_pages.items():
            start = page_size * page_index
            buf[start : start + len(payload)] = payload
    return bytes(buf)


def _build_msf2(page_size: int, stream_info_size: int, root_bytes: bytes) -> bytes:
    """Construct a minimal MSF 2.00 image."""
    total_pages = 3
    buf = bytearray(page_size * total_pages)
    buf[0 : len(_MSF2_MAGIC)] = _MSF2_MAGIC
    struct.pack_into("<I", buf, 44, page_size)
    struct.pack_into("<H", buf, 48, 1)
    struct.pack_into("<H", buf, 50, total_pages)
    struct.pack_into("<i", buf, 52, stream_info_size)
    struct.pack_into("<I", buf, 56, 0)
    struct.pack_into("<I", buf, 60, 1)  # root_index[0] -> page 1
    struct.pack_into("<I", buf, page_size, 2)  # root_pages[0] -> page 2
    buf[page_size * 2 : page_size * 2 + len(root_bytes)] = root_bytes
    return bytes(buf)


def _load_msf(raw: bytes) -> msf.PdbMultiStreamFormat:
    context = contexts.Context()
    context.layers.add_layer(physical.BufferDataLayer(context, "base", "base", raw))
    context.config["msf.base_layer"] = "base"
    layer = msf.PdbMultiStreamFormat(context, "msf", "msf")
    context.add_layer(layer)
    return layer


@pytest.mark.parametrize(
    "num_streams",
    [
        16,  # (64 - 4) // 4 == 15, so 16 exceeds the 64-byte root stream
        0x7FFFFFFF,
        0xFFFFFFFF,
    ],
)
def test_msf_rejects_num_streams_exceeding_root_stream_size(num_streams):
    """Crafted num_streams larger than StreamInfoSize must fail immediately."""
    raw = _build_big_msf(
        page_size=4096,
        stream_info_size=64,
        root_bytes=struct.pack("<I", num_streams),
    )
    layer = _load_msf(raw)

    with pytest.raises(msf.PDBFormatException, match="Number of streams"):
        layer.read_streams()
    assert layer._streams == {}


@pytest.mark.parametrize(
    "stream_size",
    [
        4096 * 2,  # needs 2 page entries (8 bytes), only 4 bytes remain in root
        0xFFFFFFFE,  # huge stream size just below nil sentinel 0xFFFFFFFF
    ],
)
def test_msf_rejects_stream_page_list_exceeding_root_stream_size(stream_size):
    """Crafted stream_sizes whose page list overflows StreamInfoSize must fail."""
    # Root stream: num_streams=1 (4B) + stream_sizes[0] (4B) + 4B remaining = 12B
    raw = _build_big_msf(
        page_size=4096,
        stream_info_size=12,
        root_bytes=struct.pack("<III", 1, stream_size, 0),
    )
    layer = _load_msf(raw)

    with pytest.raises(msf.PDBFormatException, match="page list exceeds"):
        layer.read_streams()
    assert layer._streams == {}


@pytest.mark.parametrize(
    "stream_info_size",
    [
        -4096,
        0,
        3,  # smaller than the 4-byte num_streams header
        4096 * 3 + 1,  # larger than the 3-page PDB file
        0x7FFFFFFF,
    ],
)
def test_msf_rejects_invalid_stream_info_size(stream_info_size):
    """Negative, too-small, or oversized StreamInfoSize must fail before allocating."""
    raw = _build_big_msf(
        page_size=4096,
        stream_info_size=stream_info_size,
        root_bytes=struct.pack("<I", 0),
    )
    layer = _load_msf(raw)

    with pytest.raises(msf.PDBFormatException, match="Invalid root stream size"):
        layer.read_streams()
    assert layer._streams == {}


def test_msf_partial_failure_does_not_populate_streams():
    """Failure on a later stream must not leave earlier streams cached in _streams."""
    # Stream 0 valid (10 bytes on page 3), Stream 1 overflows StreamInfoSize.
    root_bytes = struct.pack("<IIII", 2, 10, 4096 * 2, 3)
    raw = _build_big_msf(
        page_size=4096,
        stream_info_size=len(root_bytes),
        root_bytes=root_bytes,
        extra_pages=1,
        stream_pages={3: b"0123456789"},
    )
    layer = _load_msf(raw)

    with pytest.raises(msf.PDBFormatException, match="page list exceeds"):
        layer.read_streams()
    assert layer._streams == {}


def test_msf_reads_valid_streams_including_empty_and_nil():
    """Valid MSF 7.00 files with normal, zero-size, and 0xFFFFFFFF streams still load."""
    payload = b"hello-msf-stream"
    # 3 streams: stream 0 = len(payload) on page 3, stream 1 = empty (0), stream 2 = nil (0xFFFFFFFF)
    root_bytes = struct.pack("<IIIII", 3, len(payload), 0, 0xFFFFFFFF, 3)
    raw = _build_big_msf(
        page_size=4096,
        stream_info_size=len(root_bytes),
        root_bytes=root_bytes,
        extra_pages=1,
        stream_pages={3: payload},
    )
    layer = _load_msf(raw)
    layer.read_streams()

    stream0 = layer.get_stream(0)
    assert stream0 is not None
    assert stream0.read(0, len(payload)) == payload
    assert layer.get_stream(1) is None
    assert layer.get_stream(2) is None


def test_msf2_rejects_oversized_num_streams_and_accepts_zero_streams():
    """MSF 2.00 headers enforce the same structural bounds."""
    bad = _build_msf2(
        page_size=4096,
        stream_info_size=8,
        root_bytes=struct.pack("<I", 0x7FFFFFFF),
    )
    with pytest.raises(msf.PDBFormatException, match="Number of streams"):
        _load_msf(bad).read_streams()

    good_empty = _build_msf2(
        page_size=4096,
        stream_info_size=4,
        root_bytes=struct.pack("<I", 0),
    )
    layer = _load_msf(good_empty)
    layer.read_streams()
    assert layer._streams == {}

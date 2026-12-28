"""Amcache stores SHA1 hashes with "0000" in front of them."""

from types import SimpleNamespace

import pytest

from volatility3.plugins.windows.registry import amcache


@pytest.mark.parametrize(
    "sha1_hash",
    [
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "0a39a3ee5e6b4b0d3255bfef95601890afd80709",
        "0000a3ee5e6b4b0d3255bfef95601890afd80709",
    ],
)
def test_sha1_keeps_leading_zeros(sha1_hash):
    """Only the prefix is removed, not the zeros the hash itself starts with."""
    data = f"0000{sha1_hash}\0".encode("utf-16le")
    file_key = SimpleNamespace(
        get_name=lambda: "file",
        LastWriteTime=SimpleNamespace(QuadPart=0),
        get_values=lambda: [
            SimpleNamespace(
                get_name=lambda: amcache.Win10InvAppFileValName.FileId.value,
                decode_data=lambda: data,
            )
        ],
    )
    inv_app_file_key = SimpleNamespace(get_subkeys=lambda: [file_key])

    entries = list(amcache.Amcache.parse_inventory_app_file_key(inv_app_file_key))

    assert [entry.sha1_hash for _, entry in entries] == [sha1_hash]

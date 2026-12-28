"""FileHandlerInterface must reject path traversal and unsafe filename components."""

import os

import pytest

from volatility3.cli import CommandLine
from volatility3.cli.volshell import generic


@pytest.mark.parametrize(
    "filename",
    [
        "../escape.dmp",
        "..\\escape.dmp",
        "sub/file.dmp",
        "sub\\file.dmp",
        "/abs.dmp",
        "\\abs.dmp",
        "registry.evil/../../tmp/pwned.hive",
    ],
)
@pytest.mark.parametrize(
    "sep, altsep",
    [("/", None), ("\\", "/")],
    ids=["posix", "windows"],
)
def test_file_handler_rejects_path_separators(monkeypatch, filename, sep, altsep):
    """Reject both forward and backslashes regardless of the host OS."""
    monkeypatch.setattr(os.path, "sep", sep)
    monkeypatch.setattr(os.path, "altsep", altsep)

    with pytest.raises(ValueError, match="path separators"):
        generic.NullFileHandler(filename)


@pytest.mark.parametrize(
    "filename",
    [
        "",
        ".",
        "..",
        "C:escape.dmp",
        "d:escape.dmp",
        "C:",
    ],
)
def test_file_handler_rejects_empty_relative_and_drive_names(filename):
    """Reject empty names, dot directory entries, and Windows drive prefixes."""
    with pytest.raises(ValueError):
        generic.NullFileHandler(filename)


def test_file_handler_rejects_invalid_reassignment():
    """Updating preferred_filename after creation must enforce the same checks."""
    handler = generic.NullFileHandler("valid.dmp")
    with pytest.raises(ValueError, match="path separators"):
        handler.preferred_filename = "../escape.dmp"
    assert handler.preferred_filename == "valid.dmp"


@pytest.mark.parametrize(
    "filename",
    [
        "pid.4.System.0x140000000.dmp",
        "registry.SYSTEM.0xffffa001.hive",
        "file.0x1.0x2.DataSectionObject.test.txt:Zone.Identifier.dat",
        ".hidden.dmp",
        "..leadingdots.dmp",
        "a..b.dmp",
    ],
)
def test_file_handler_accepts_valid_filenames(filename):
    """Accept ordinary single-component filenames produced by plugins."""
    handler = generic.NullFileHandler(filename)
    assert handler.preferred_filename == filename


@pytest.mark.parametrize("direct", [True, False], ids=["direct", "memory"])
@pytest.mark.parametrize(
    "payload",
    [
        "../escaped.dmp",
        "/escaped.dmp",
        "sub/escaped.dmp",
        "..\\escaped.dmp",
        "C:escaped.dmp",
        "..",
        ".",
        "",
    ],
)
def test_cli_file_handler_blocks_traversal_and_leaves_no_files(
    tmp_path, direct, payload
):
    """CLI file handlers must reject traversal payloads without writing files."""
    out_dir = tmp_path / "output"
    out_dir.mkdir()

    cli = CommandLine()
    cli.output_dir = str(out_dir)
    handler_cls = cli.file_handler_class_factory(direct=direct)

    with pytest.raises(ValueError):
        handler_cls(payload)

    assert list(tmp_path.iterdir()) == [out_dir]
    assert list(out_dir.iterdir()) == []


@pytest.mark.parametrize("direct", [True, False], ids=["direct", "memory"])
def test_cli_file_handler_writes_valid_files_and_handles_collisions(tmp_path, direct):
    """Valid filenames write inside output_dir and deduplicate collisions."""
    out_dir = tmp_path / "output"
    out_dir.mkdir()

    cli = CommandLine()
    cli.output_dir = str(out_dir)
    handler_cls = cli.file_handler_class_factory(direct=direct)

    with handler_cls("sample.dmp") as first:
        first.write(b"first")

    with handler_cls("sample.dmp") as second:
        second.write(b"second")

    assert (out_dir / "sample.dmp").read_bytes() == b"first"
    assert (out_dir / "sample-1.dmp").read_bytes() == b"second"

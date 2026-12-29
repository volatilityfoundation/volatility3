"""FileHandlerInterface must reject path traversal and unsafe filename components."""

import os
from types import SimpleNamespace

import pytest

from volatility3.cli import CommandLine
from volatility3.cli.volshell import generic
from volatility3.framework import contexts
from volatility3.framework.layers import physical
from volatility3.plugins.linux import elfs
from volatility3.plugins.windows.registry import hivelist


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


@pytest.mark.parametrize("comm", [b"a/b\\c\x00", b"../evil\\proc\x00"])
def test_linux_elf_dump_sanitizes_process_comm(monkeypatch, tmp_path, comm):
    """linux.elfs.Elfs.elf_dump must sanitize task.comm containing / or \\."""
    out_dir = tmp_path / "output"
    out_dir.mkdir()

    cli = CommandLine()
    cli.output_dir = str(out_dir)
    handler_cls = cli.file_handler_class_factory(direct=True)

    page = bytearray(0x1000)
    page[:4] = b"\x7fELF"
    context = contexts.Context()
    layer = physical.BufferDataLayer(context, "proc", "proc", bytes(page))
    layer.page_size = 0x1000
    layer.page_mask = ~0xFFF
    context.layers.add_layer(layer)

    fake_phdr = SimpleNamespace(
        p_type=SimpleNamespace(description="PT_LOAD"), p_vaddr=0, p_memsz=0x100
    )
    fake_elf = SimpleNamespace(
        is_valid=lambda: True, get_program_headers=lambda: [fake_phdr]
    )
    monkeypatch.setattr(context, "object", lambda *args, **kwargs: fake_elf)

    vma = SimpleNamespace(vm_start=0)
    task = SimpleNamespace(pid=42, comm=comm)
    monkeypatch.setattr(
        elfs.utility,
        "array_to_string",
        lambda raw: raw.split(b"\x00", 1)[0].decode("utf-8"),
    )

    file_handle = elfs.Elfs.elf_dump(
        context, "proc", "elf_table", vma, task, handler_cls
    )
    assert file_handle is not None
    file_handle.close()

    comm_str = comm.split(b"\x00", 1)[0].decode("utf-8")
    expected_name = handler_cls.sanitize_filename(f"pid.42.{comm_str}.0x0.dmp")
    assert file_handle.preferred_filename == expected_name
    assert (out_dir / expected_name).exists()
    assert list(tmp_path.iterdir()) == [out_dir]


def test_hivelist_sanitized_name_passes_file_handler():
    """Hive names containing forward slashes sanitize cleanly for FileHandlerInterface."""
    raw_hive_name = r"\Device\HarddiskVolume1\evil/../../pwned.hive"
    sanitized_hive = hivelist.HiveList._sanitize_hive_name(None, raw_hive_name)
    filename = generic.NullFileHandler.sanitize_filename(
        f"registry.{sanitized_hive}.0xffffa001.hive"
    )
    handler = generic.NullFileHandler(filename)
    assert handler.preferred_filename == "registry.evil___pwnedhive.0xffffa001.hive"

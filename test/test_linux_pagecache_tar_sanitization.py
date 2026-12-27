"""Pagecache tar recovery must sanitize archive paths and symlink targets."""

import dataclasses
import io
import logging
import tarfile
import types
from unittest import mock

import pytest

from volatility3.plugins.linux import pagecache


@dataclasses.dataclass
class _FakeInodeUser:
    path: str


def _make_recover_fs(has_uuid: bool = True) -> pagecache.RecoverFs:
    plugin = object.__new__(pagecache.RecoverFs)
    sb_type = types.SimpleNamespace(
        has_member=lambda name: has_uuid and name == "s_uuid"
    )
    vmlinux = types.SimpleNamespace(layer_name="memory", get_type=lambda name: sb_type)
    plugin._context = types.SimpleNamespace(
        modules={"vmlinux": vmlinux},
        layers={"memory": types.SimpleNamespace(name="memory")},
    )
    return plugin


def _make_fake_inode_in(
    path: str,
    uuid: str = "sb-uuid",
    major: int = 8,
    minor: int = 1,
    is_reg: bool = False,
    is_dir: bool = False,
    is_link: bool = False,
    symlink_dest: str = "",
):
    if is_link:
        string_ptr = types.SimpleNamespace(
            cast=lambda *args, **kwargs: symlink_dest,
        )
        i_link = types.SimpleNamespace(
            is_readable=lambda: True,
            dereference=lambda: string_ptr,
        )
    else:
        i_link = None

    inode = types.SimpleNamespace(
        is_reg=is_reg,
        is_dir=is_dir,
        is_link=is_link,
        has_member=lambda name: is_link and name == "i_link",
        i_link=i_link,
        vol=types.SimpleNamespace(offset=0x1000),
    )
    superblock = types.SimpleNamespace(
        uuid=uuid,
        major=major,
        minor=minor,
        get_type=lambda: "ext4",
    )
    inode_in = types.SimpleNamespace(
        path=path,
        inode=inode,
        superblock=superblock,
    )
    inode_in.to_user = lambda layer: _FakeInodeUser(path=inode_in.path)
    return inode_in


def _read_tar_members(buffer: io.BytesIO, compression_format: str = ""):
    buffer.seek(0)
    mode = f"r:{compression_format}"
    with tarfile.open(fileobj=buffer, mode=mode) as tar:
        return tar.getmembers(), {
            member.name: tar.extractfile(member).read()
            for member in tar.getmembers()
            if member.isfile()
        }


@pytest.mark.parametrize(
    "raw_path, expected",
    [
        ("/etc/passwd", "etc/passwd"),
        ("///var//log///syslog", "var/log/syslog"),
        ("../../etc/cron.d/evil", "etc/cron.d/evil"),
        ("/var/../../etc/shadow", "etc/shadow"),
        ("a/b/../c/./file.txt", "a/c/file.txt"),
        ("..\\..\\windows\\system32\\evil.exe", "windows/system32/evil.exe"),
        ("foo\x00bar/baz", "foobar/baz"),
        ("dir/foo..bar", "dir/foo..bar"),
        ("dir/..hidden", "dir/..hidden"),
        ("/", ""),
        (".", ""),
        ("../../..", ""),
        ("", ""),
    ],
)
def test_sanitize_tar_path(raw_path, expected):
    assert pagecache.RecoverFs._sanitize_tar_path(raw_path) == expected


@pytest.mark.parametrize(
    "entry_path, link_target, expected",
    [
        ("a/b/link", "../c/target", "../c/target"),
        ("a/b/link", "target", "target"),
        ("a/b/link", "../../../../etc/passwd", "../../etc/passwd"),
        ("top_link", "../etc/passwd", "etc/passwd"),
        ("a/link", "sub/../../rootfile", "sub/../../rootfile"),
        ("top_link", "../..", ""),
        ("top_link", ".", ""),
        ("top_link", "", ""),
        ("top_link", "..\\foo\x00bar", "foobar"),
    ],
)
def test_sanitize_relative_link_target(entry_path, link_target, expected):
    assert (
        pagecache.RecoverFs._sanitize_relative_link_target(entry_path, link_target)
        == expected
    )


def test_tar_add_reg_inode_sanitizes_prefix_and_path(monkeypatch):
    plugin = _make_recover_fs()
    payload = b"sample content"

    def write_bytes(context, layer_name, inode, stream):
        stream.write(payload)

    monkeypatch.setattr(
        pagecache.InodePages, "write_inode_content_to_stream", write_bytes
    )

    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:") as tar:
        written = plugin._tar_add_reg_inode(
            None,
            "memory",
            tar,
            types.SimpleNamespace(
                path="/../../etc/passwd", inode=types.SimpleNamespace()
            ),
            path_prefix="/../uuid-1",
            mtime=1234.0,
        )

    members, contents = _read_tar_members(buffer)
    assert written == len(payload)
    assert len(members) == 1
    assert members[0].name == "uuid-1/etc/passwd"
    assert not members[0].name.startswith("/")
    assert contents["uuid-1/etc/passwd"] == payload


def test_tar_add_reg_inode_empty_path_skips_with_warning(monkeypatch, caplog):
    plugin = _make_recover_fs()
    writer = mock.Mock()
    monkeypatch.setattr(pagecache.InodePages, "write_inode_content_to_stream", writer)

    buffer = io.BytesIO()
    with caplog.at_level(logging.WARNING, logger=pagecache.__name__):
        with tarfile.open(fileobj=buffer, mode="w:") as tar:
            written = plugin._tar_add_reg_inode(
                None,
                "memory",
                tar,
                types.SimpleNamespace(path="/../../", inode=types.SimpleNamespace()),
                path_prefix="uuid-1",
            )

    members, _ = _read_tar_members(buffer)
    assert written == 0
    assert members == []
    writer.assert_not_called()
    assert any(rec.levelno == logging.WARNING for rec in caplog.records)


def test_tar_add_dir_sanitizes_and_skips_empty(caplog):
    plugin = _make_recover_fs()
    buffer = io.BytesIO()
    with caplog.at_level(logging.WARNING, logger=pagecache.__name__):
        with tarfile.open(fileobj=buffer, mode="w:") as tar:
            plugin._tar_add_dir(tar, "/uuid-1/../../etc/cron.d", mtime=1234.0)
            plugin._tar_add_dir(tar, "/../..", mtime=1234.0)

    members, _ = _read_tar_members(buffer)
    assert [member.name for member in members] == ["etc/cron.d"]
    assert all(member.isdir() for member in members)
    assert len(caplog.records) == 1
    assert caplog.records[0].levelno == logging.WARNING


@pytest.mark.parametrize(
    "source, dest, prefix, expected_name, expected_linkname, expect_warning",
    [
        (
            "/usr/bin/link",
            "/../../etc/passwd",
            "uuid-1",
            "uuid-1/usr/bin/link",
            "../../etc/passwd",
            True,
        ),
        (
            "/usr/bin/link",
            "/bin/bar",
            "uuid-1",
            "uuid-1/usr/bin/link",
            "../../bin/bar",
            False,
        ),
        (
            "/usr/bin/link",
            "/",
            "uuid-1",
            "uuid-1/usr/bin/link",
            "../..",
            False,
        ),
        (
            "/link",
            "/",
            "uuid-1",
            "uuid-1/link",
            ".",
            False,
        ),
        (
            "/a/b/link",
            "../../../../etc/passwd",
            "uuid-1",
            "uuid-1/a/b/link",
            "../../etc/passwd",
            True,
        ),
        (
            "/a/link",
            "..\\..\\etc\\passwd",
            "uuid-1",
            "uuid-1/a/link",
            "../etc/passwd",
            True,
        ),
    ],
)
def test_tar_add_lnk_sanitization(
    caplog, source, dest, prefix, expected_name, expected_linkname, expect_warning
):
    plugin = _make_recover_fs()
    buffer = io.BytesIO()
    with caplog.at_level(logging.WARNING, logger=pagecache.__name__):
        with tarfile.open(fileobj=buffer, mode="w:") as tar:
            plugin._tar_add_lnk(tar, source, dest, prefix, mtime=1234.0)

    members, _ = _read_tar_members(buffer)
    assert len(members) == 1
    assert members[0].issym()
    assert members[0].name == expected_name
    assert members[0].linkname == expected_linkname
    warnings = [rec for rec in caplog.records if rec.levelno == logging.WARNING]
    assert bool(warnings) is expect_warning


@pytest.mark.parametrize(
    "source, dest",
    [
        ("/..", "target"),
        ("/top_link", ""),
        ("/top_link", "../.."),
    ],
)
def test_tar_add_lnk_skips_empty_source_or_target(caplog, source, dest):
    plugin = _make_recover_fs()
    buffer = io.BytesIO()
    with caplog.at_level(logging.WARNING, logger=pagecache.__name__):
        with tarfile.open(fileobj=buffer, mode="w:") as tar:
            plugin._tar_add_lnk(tar, source, dest, "uuid-1")

    members, _ = _read_tar_members(buffer)
    assert members == []
    assert any(rec.levelno == logging.WARNING for rec in caplog.records)


def test_recover_files_sanitizes_prefix_and_path_separately(monkeypatch, caplog):
    plugin = _make_recover_fs()
    traversal_path = "/../../etc/passwd"
    inodes = [
        _make_fake_inode_in(path=traversal_path, uuid="sb-uuid", is_reg=True),
    ]
    monkeypatch.setattr(pagecache.Files, "get_inodes", lambda **kwargs: iter(inodes))
    monkeypatch.setattr(
        pagecache.InodePages,
        "write_inode_content_to_stream",
        lambda context, layer_name, inode, stream: stream.write(b"data"),
    )

    buffer = io.BytesIO()
    with caplog.at_level(logging.WARNING, logger=pagecache.__name__):
        rows = list(plugin._recover_files(buffer, "vmlinux", "gz", False))

    members, contents = _read_tar_members(buffer, "gz")
    assert [member.name for member in members] == ["sb-uuid", "sb-uuid/etc/passwd"]
    assert contents["sb-uuid/etc/passwd"] == b"data"
    assert len(rows) == 1
    assert rows[0][1][0] == traversal_path
    assert rows[0][1][1] == 4
    warnings = [rec for rec in caplog.records if rec.levelno == logging.WARNING]
    assert len(warnings) == 1


def test_recover_files_root_dir_single_entry_without_warning(monkeypatch, caplog):
    plugin = _make_recover_fs()
    inodes = [
        _make_fake_inode_in(path="/", uuid="sb-uuid", is_dir=True),
    ]
    monkeypatch.setattr(pagecache.Files, "get_inodes", lambda **kwargs: iter(inodes))

    buffer = io.BytesIO()
    with caplog.at_level(logging.WARNING, logger=pagecache.__name__):
        rows = list(plugin._recover_files(buffer, "vmlinux", "gz", False))

    members, _ = _read_tar_members(buffer, "gz")
    assert [member.name for member in members] == ["sb-uuid"]
    assert members[0].isdir()
    assert len(rows) == 1
    assert rows[0][1][0] == "/"
    assert [rec for rec in caplog.records if rec.levelno == logging.WARNING] == []


def test_recover_files_sanitizes_prefix_and_preserves_symlink_display(
    monkeypatch, caplog
):
    plugin = _make_recover_fs()
    raw_link_path = "/a/../b/link"
    raw_link_dest = "/../../etc/hosts"
    inodes = [
        _make_fake_inode_in(
            path=raw_link_path,
            uuid="../evil-uuid",
            is_link=True,
            symlink_dest=raw_link_dest,
        ),
        _make_fake_inode_in(
            path="/../..",
            uuid="other-uuid",
            is_reg=True,
        ),
    ]
    monkeypatch.setattr(pagecache.Files, "get_inodes", lambda **kwargs: iter(inodes))

    buffer = io.BytesIO()
    with caplog.at_level(logging.WARNING, logger=pagecache.__name__):
        rows = list(plugin._recover_files(buffer, "vmlinux", "gz", False))

    members, _ = _read_tar_members(buffer, "gz")
    assert [member.name for member in members] == ["evil-uuid", "evil-uuid/b/link"]
    assert members[1].issym()
    assert members[1].linkname == "../etc/hosts"
    assert len(rows) == 1
    assert rows[0][1][0] == pagecache.InodeUser.format_symlink(
        raw_link_path, raw_link_dest
    )
    warnings = [rec for rec in caplog.records if rec.levelno == logging.WARNING]
    assert len(warnings) >= 3

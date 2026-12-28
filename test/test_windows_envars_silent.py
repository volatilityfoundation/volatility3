"""windows.envars --silent must hide the common variables it lists."""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from volatility3.framework import interfaces, objects
from volatility3.plugins.windows import envars

ENVIRONMENT = [
    ("COMPUTERNAME", "WORKSTATION"),
    ("TMP", "C:\\Windows\\TEMP"),
    ("PAYLOAD_URL", "http://example.invalid/stage2"),
]


def _task():
    environment = SimpleNamespace(vol=SimpleNamespace(offset=0x1000))
    peb = SimpleNamespace(ProcessParameters=SimpleNamespace(Environment=environment))
    return SimpleNamespace(
        UniqueProcessId=4242,
        ImageFileName="sample.exe",
        get_peb=lambda: peb,
        environment_variables=lambda: iter(ENVIRONMENT),
    )


def _listed_variables(config):
    plugin = SimpleNamespace(
        config=interfaces.configuration.HierarchicalDict(config),
        _get_silent_vars=lambda: ["COMPUTERNAME", "TMP"],
    )
    with patch.object(objects.utility, "array_to_string", side_effect=str):
        return [row[3] for _, row in envars.Envars._generator(plugin, [_task()])]


def test_silent_is_a_declared_option():
    names = {req.name for req in envars.Envars.get_requirements()}
    assert "silent" in names


@pytest.mark.parametrize(
    "config, expected",
    [
        ({"silent": True}, ["PAYLOAD_URL"]),
        ({"silent": False}, ["COMPUTERNAME", "TMP", "PAYLOAD_URL"]),
        ({}, ["COMPUTERNAME", "TMP", "PAYLOAD_URL"]),
    ],
    ids=["silent", "not-silent", "unset"],
)
def test_silent_filters_common_variables(config, expected):
    assert _listed_variables(config) == expected

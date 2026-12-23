"""Offline unit tests for volatility3.framework.renderers.format_hints.MultiTypeData."""
from volatility3.framework.renderers import format_hints


def test_multitypedata_equality_matches_identical_instances():
    a = format_hints.MultiTypeData(b'hello', encoding='utf-8', split_nulls=True, show_hex=False)
    b = format_hints.MultiTypeData(b'hello', encoding='utf-8', split_nulls=True, show_hex=False)
    assert a == b
    assert not (a != b)


def test_multitypedata_inequality_consistent_with_equality():
    a = format_hints.MultiTypeData(b'hello', encoding='utf-8')
    diff_bytes = format_hints.MultiTypeData(b'world', encoding='utf-8')
    diff_enc = format_hints.MultiTypeData(b'hello', encoding='utf-16-le')
    diff_int = format_hints.MultiTypeData(42, encoding='utf-8')
    assert a != diff_bytes and not (a == diff_bytes)
    assert a != diff_enc and not (a == diff_enc)
    assert a != diff_int and not (a == diff_int)
    assert format_hints.MultiTypeData(42) == format_hints.MultiTypeData(42)

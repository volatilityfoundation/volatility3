# This file is Copyright 2026 Volatility Foundation and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
"""Unit tests for the core object model, templates, Array, and AggregateType."""

import collections
import copy
import pickle
import struct

import pytest

from volatility3.framework import contexts, interfaces, objects
from volatility3.framework.layers import physical
from volatility3.framework.objects import templates


def _make_context_with_buffer(data: bytes):
    """Creates a Context with a single BufferDataLayer backed by data."""
    ctx = contexts.Context()
    layer = physical.BufferDataLayer(
        context=ctx,
        config_path="layers.buf",
        name="buf",
        buffer=data,
    )
    ctx.layers.add_layer(layer)
    return ctx


def _uint32_template(type_name: str = "test!uint32") -> templates.ObjectTemplate:
    return templates.ObjectTemplate(
        object_class=objects.Integer,
        type_name=type_name,
        data_format=objects.DataFormatInfo(length=4, byteorder="little", signed=False),
    )


def test_object_information_contains_and_getitem():
    info = interfaces.objects.ObjectInformation(
        layer_name="buf",
        offset=0x10,
        native_layer_name="buf",
        member_name="field_a",
        size=4,
    )
    for field in (
        "layer_name",
        "offset",
        "native_layer_name",
        "member_name",
        "parent",
        "size",
    ):
        assert field in info
    assert info["layer_name"] == "buf"
    assert info["offset"] == 0x10
    assert info["member_name"] == "field_a"
    assert info["parent"] is None
    assert info["size"] == 4

    assert "nonexistent" not in info
    with pytest.raises(KeyError):
        _ = info["nonexistent"]


def test_readonly_mapping_and_vol_proxy_caching():
    backing = collections.ChainMap({"a": 1}, {"b": 2})
    rom = interfaces.objects.ReadOnlyMapping(backing)
    assert rom.a == 1
    assert rom.b == 2
    assert rom["a"] == 1
    with pytest.raises(AttributeError):
        _ = rom.missing
    with pytest.raises(TypeError):
        rom["a"] = 99  # type: ignore[index]

    ctx = _make_context_with_buffer(struct.pack("<I", 0x12345678))
    tpl = _uint32_template()

    # Template.vol returns a cached proxy that reflects live _vol updates
    proxy1 = tpl.vol
    proxy2 = tpl.vol
    assert proxy1 is proxy2
    assert tpl.data_format.length == 4
    with pytest.raises(AttributeError):
        _ = tpl.does_not_exist

    tpl.update_vol(custom_tag="updated")
    assert tpl.vol is proxy1
    assert tpl.vol.custom_tag == "updated"
    assert tpl.custom_tag == "updated"

    # Clones are isolated from update_vol and have their own proxy
    cloned = tpl.clone()
    assert cloned.vol is not tpl.vol
    assert "custom_tag" not in cloned.vol
    assert cloned.vol.type_name == tpl.vol.type_name

    # Deepcopy and direct _vol replacement never serve a stale proxy
    copied = copy.deepcopy(tpl)
    assert copied.vol is not tpl.vol
    assert copied.vol.custom_tag == "updated"
    copied.update_vol(custom_tag="copied_only")
    assert tpl.vol.custom_tag == "updated"
    assert copied.vol.custom_tag == "copied_only"

    replaced_vol = collections.ChainMap({"type_name": "test!replaced"})
    copied._vol = replaced_vol
    assert copied.vol._dict is replaced_vol
    assert copied.vol.type_name == "test!replaced"

    # ObjectInterface.vol returns a cached proxy that reflects live _vol updates
    obj = cloned(
        context=ctx,
        object_info=interfaces.objects.ObjectInformation(
            layer_name="buf", offset=0, native_layer_name="buf", size=4
        ),
    )
    obj_proxy = obj.vol
    assert obj.vol is obj_proxy
    obj._vol["extra"] = 42
    assert obj.vol.extra == 42


def test_object_template_call_fastpath_and_mutations():
    data = struct.pack("<II", 0x11223344, 0xAABBCCDD)
    ctx = _make_context_with_buffer(data)
    tpl = _uint32_template()
    info = interfaces.objects.ObjectInformation(
        layer_name="buf", offset=0, native_layer_name="buf", size=4
    )

    # Fast path (maps[0] empty): populate _base_call_kwargs and call twice
    val1 = tpl(context=ctx, object_info=info)
    val2 = tpl(context=ctx, object_info=info)
    assert int(val1) == 0x11223344
    assert int(val2) == 0x11223344

    # Mutate via update_vol(): must bypass cached base kwargs
    tpl.update_vol(
        data_format=objects.DataFormatInfo(length=4, byteorder="big", signed=False)
    )
    val_be = tpl(context=ctx, object_info=info)
    assert int(val_be) == 0x44332211

    # Clone resets update_vol overrides back to original little-endian format
    cloned = tpl.clone()
    val_clone = cloned(context=ctx, object_info=info)
    assert int(val_clone) == 0x11223344

    # Direct _vol.maps[0] mutation on a fresh template after fast-path call
    tpl2 = _uint32_template()
    assert int(tpl2(context=ctx, object_info=info)) == 0x11223344
    tpl2._vol.maps[0]["data_format"] = objects.DataFormatInfo(
        length=4, byteorder="big", signed=False
    )
    assert int(tpl2(context=ctx, object_info=info)) == 0x44332211

    # Overriding object_class via update_vol()
    tpl3 = _uint32_template()
    tpl3.update_vol(object_class=objects.Pointer)
    ptr_obj = tpl3(context=ctx, object_info=info)
    assert isinstance(ptr_obj, objects.Pointer)
    assert int(ptr_obj) == (0x11223344 & ctx.layers["buf"].address_mask)


def test_array_getitem_indices_slices_and_bounds():
    values = [10, 20, 30, 40, 50]
    data = struct.pack("<5I", *values)
    ctx = _make_context_with_buffer(data)
    u32 = _uint32_template()
    arr = objects.Array(
        context=ctx,
        type_name="test!array",
        object_info=interfaces.objects.ObjectInformation(
            layer_name="buf", offset=0, native_layer_name="buf", size=len(data)
        ),
        count=len(values),
        subtype=u32,
    )

    # Positive & negative integer indices
    for idx, expected in enumerate(values):
        assert int(arr[idx]) == expected
    assert int(arr[-1]) == 50
    assert int(arr[-5]) == 10

    # Out-of-range positive & negative indices raise IndexError
    with pytest.raises(IndexError):
        _ = arr[5]
    with pytest.raises(IndexError):
        _ = arr[-6]

    # Custom __index__ object
    class _Idx:
        def __index__(self) -> int:
            return 2

    assert int(arr[_Idx()]) == 30

    # Slices: positive step, negative step, empty slice, full slice
    assert [int(x) for x in arr[1:4]] == [20, 30, 40]
    assert [int(x) for x in arr[::2]] == [10, 30, 50]
    assert [int(x) for x in arr[::-1]] == [50, 40, 30, 20, 10]
    assert [int(x) for x in arr[3:1:-1]] == [40, 30]
    assert arr[3:3] == []
    assert [int(x) for x in arr[:]] == values

    # Empty array edge cases
    empty = objects.Array(
        context=ctx,
        type_name="test!empty_array",
        object_info=interfaces.objects.ObjectInformation(
            layer_name="buf", offset=0, native_layer_name="buf", size=0
        ),
        count=0,
        subtype=None,
    )
    assert empty[:] == []
    with pytest.raises(IndexError):
        _ = empty[0]
    with pytest.raises(IndexError):
        _ = empty[-1]


def test_primitive_pickling_and_aggregate_member_access():
    data = struct.pack("<III", 0xDEADBEEF, 0xCAFEBABE, 0x01020304)
    ctx = _make_context_with_buffer(data)
    u32 = _uint32_template()

    # PrimitiveObject pickling preserves value and _vol.maps layout
    prim = u32(
        context=ctx,
        object_info=interfaces.objects.ObjectInformation(
            layer_name="buf", offset=0, native_layer_name="buf", size=4
        ),
    )
    assert int(prim) == 0xDEADBEEF
    unpickled = pickle.loads(pickle.dumps(prim))
    assert int(unpickled) == 0xDEADBEEF
    assert unpickled.vol.type_name == "test!uint32"
    assert unpickled.vol.offset == 0

    # AggregateType member access, caching, name mangling, and missing attr
    struct_tpl = templates.ObjectTemplate(
        object_class=objects.StructType,
        type_name="test!MyStruct",
        size=12,
        members={
            "first": (0, u32),
            "second": (4, u32),
            "__mangled": (8, u32),
        },
    )
    instance = struct_tpl(
        context=ctx,
        object_info=interfaces.objects.ObjectInformation(
            layer_name="buf", offset=0, native_layer_name="buf", size=12
        ),
    )
    first_1 = instance.first
    first_2 = instance.first
    assert first_1 is first_2
    assert int(first_1) == 0xDEADBEEF
    assert int(instance.second) == 0xCAFEBABE
    assert int(instance._StructType__mangled) == 0x01020304
    assert instance.member("first") is first_1

    with pytest.raises(AttributeError):
        _ = instance.no_such_member

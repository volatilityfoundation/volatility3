"""Modules.module_lookup_by_address must resolve symbols from the matched module."""

from types import SimpleNamespace

import pytest

from volatility3.framework import constants
from volatility3.framework.symbols.linux.utilities import modules as linux_modules


def _make_context(address_mask: int, module_symbols: dict, kernel_symbols: dict = None):
    """Build a minimal context with a fake kernel layer and module symbol lookup."""
    kernel_symbols = kernel_symbols or {}
    requested_offsets = []

    def kernel_object(object_type: str, offset: int, absolute: bool = False):
        assert object_type == "module"
        assert absolute is True
        requested_offsets.append(offset)
        syms = module_symbols.get(offset, {})
        return SimpleNamespace(get_symbol_by_address=lambda addr: syms.get(addr))

    def get_symbols_by_absolute_location(addr: int):
        return kernel_symbols.get(addr, [])

    kernel = SimpleNamespace(
        layer_name="primary",
        object=kernel_object,
        get_symbols_by_absolute_location=get_symbols_by_absolute_location,
    )
    layer = SimpleNamespace(address_mask=address_mask)
    context = SimpleNamespace(
        modules={"kernel": kernel},
        layers={"primary": layer},
    )
    return context, requested_offsets


@pytest.mark.parametrize(
    "address_mask, base_a, base_b, base_kernel",
    [
        (0xFFFFFFFF, 0xF8010000, 0xF8020000, 0xC1000000),
        (0xFFFFFFFFFFFF, 0xFFFFA0420000, 0xFFFFA0450000, 0xFFFF81000000),
        (0x01FFFFFFFFFFFFFF, 0x01FFFFA0420000, 0x01FFFFA0450000, 0x01FFFF81000000),
    ],
    ids=["32bit", "64bit-4level", "64bit-la57"],
)
@pytest.mark.parametrize(
    "order",
    ["kernel-last", "lkm-last", "kernel-first"],
)
def test_module_lookup_uses_matched_module_offset(
    address_mask, base_a, base_b, base_kernel, order
):
    """LKM symbol resolution must instantiate `struct module` at match.offset."""
    mod_a = linux_modules.ModuleInfo(
        offset=base_a + 0x6260,
        name="rfcomm",
        start=base_a,
        end=base_a + 0x8000,
    )
    mod_b = linux_modules.ModuleInfo(
        offset=base_b + 0x51D0,
        name="nfsd",
        start=base_b,
        end=base_b + 0x8000,
    )
    kern = linux_modules.ModuleInfo(
        offset=base_kernel,
        name=constants.linux.KERNEL_NAME,
        start=base_kernel,
        end=base_kernel + 0x400000,
    )

    if order == "kernel-last":
        # Matches ModuleGatherers.all_gatherers_identifier ordering.
        gathered = [mod_a, mod_b, kern]
    elif order == "lkm-last":
        gathered = [mod_a, mod_b]
    else:
        gathered = [kern, mod_a, mod_b]

    target_addr = base_a + 0x100
    context, requested_offsets = _make_context(
        address_mask=address_mask,
        module_symbols={
            mod_a.offset: {target_addr: "rfcomm_hook_fn"},
            mod_b.offset: {},
            kern.offset: {},
        },
    )

    match, symbol_name = linux_modules.Modules.module_lookup_by_address(
        context, "kernel", gathered, target_addr
    )

    assert match == mod_a
    assert symbol_name == "rfcomm_hook_fn"
    assert requested_offsets == [mod_a.offset]


def test_module_lookup_resolves_kernel_symbol_and_strips_table_prefix():
    """Addresses inside __kernel__ resolve via kernel symbols without module lookup."""
    mod_a = linux_modules.ModuleInfo(
        0xFFFFA0426260, "rfcomm", 0xFFFFA0420000, 0xFFFFA0428000
    )
    kern = linux_modules.ModuleInfo(
        0xFFFF81000000, constants.linux.KERNEL_NAME, 0xFFFF81000000, 0xFFFF81400000
    )
    target_addr = 0xFFFF8122B376
    context, requested_offsets = _make_context(
        address_mask=0xFFFFFFFFFFFF,
        module_symbols={},
        kernel_symbols={target_addr: ["symbol_table!n_tty_receive_buf"]},
    )

    match, symbol_name = linux_modules.Modules.module_lookup_by_address(
        context, "kernel", [mod_a, kern], target_addr
    )

    assert match == kern
    assert symbol_name == "n_tty_receive_buf"
    assert requested_offsets == []


def test_module_lookup_overlapping_modules_uses_first_match_offset():
    """Overlapping module ranges must warn and resolve from matches[0].offset."""
    first = linux_modules.ModuleInfo(
        0xFFFFA0101000, "mod_first", 0xFFFFA0100000, 0xFFFFA0108000
    )
    second = linux_modules.ModuleInfo(
        0xFFFFA0102000, "mod_second", 0xFFFFA0100000, 0xFFFFA0108000
    )
    target_addr = 0xFFFFA0100200
    context, requested_offsets = _make_context(
        address_mask=0xFFFFFFFFFFFF,
        module_symbols={
            first.offset: {target_addr: "first_sym"},
            second.offset: {target_addr: "second_sym"},
        },
    )

    with pytest.warns(UserWarning, match="overlap"):
        match, symbol_name = linux_modules.Modules.module_lookup_by_address(
            context, "kernel", [first, second], target_addr
        )

    assert match == first
    assert symbol_name == "first_sym"
    assert requested_offsets == [first.offset]


def test_module_lookup_unmatched_and_invalid_inputs():
    """Unmatched addresses return (None, None) and invalid module lists raise ValueError."""
    mod_a = linux_modules.ModuleInfo(
        0xFFFFA0426260, "rfcomm", 0xFFFFA0420000, 0xFFFFA0428000
    )
    unmasked = linux_modules.ModuleInfo(
        0xFFFFFFFFA0426260, "rfcomm", 0xFFFFFFFFA0420000, 0xFFFFFFFFA0428000
    )
    context, _ = _make_context(address_mask=0xFFFFFFFFFFFF, module_symbols={})

    assert linux_modules.Modules.module_lookup_by_address(
        context, "kernel", [mod_a], 0xFFFF90000000
    ) == (None, None)

    with pytest.raises(ValueError, match="Empty list"):
        linux_modules.Modules.module_lookup_by_address(
            context, "kernel", [], 0xFFFFA0420100
        )

    with pytest.raises(ValueError, match="run_modules_scanners"):
        linux_modules.Modules.module_lookup_by_address(
            context, "kernel", [unmasked], 0xFFFFA0420100
        )

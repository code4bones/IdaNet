"""Decompile a function with Hex-Rays."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.errors import REQUEST_REJECTED, RpcError
from idasrv.util import address, get_address


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params, "ea", required=True)
    assert ea is not None

    def collect() -> dict[str, Any]:
        import ida_funcs
        import ida_hexrays

        func = ida_funcs.get_func(ea)
        if func is None:
            raise RpcError(
                REQUEST_REJECTED,
                "no function at address",
                {"ea": address(ea)},
            )
        if not ida_hexrays.init_hexrays_plugin():
            raise RpcError(REQUEST_REJECTED, "Hex-Rays decompiler is not available")
        cfunc = ida_hexrays.decompile(func.start_ea)
        if cfunc is None:
            raise RpcError(
                REQUEST_REJECTED,
                "decompilation failed",
                {"ea": address(func.start_ea)},
            )
        return {
            "ea": address(func.start_ea),
            "name": ida_funcs.get_func_name(func.start_ea) or "",
            "text": str(cfunc),
        }

    return ctx.bridge.call(collect, write=False, timeout=120.0, description="idb.decompile")


METHOD = MethodSpec(
    name="idb.decompile",
    group="idb",
    summary="Decompile the function containing ea and return C-like text.",
    kind="sync",
    supports_defer=True,
    params={
        "type": "object",
        "properties": {"ea": {"type": ["integer", "string"]}},
        "required": ["ea"],
    },
    handler=handle,
)

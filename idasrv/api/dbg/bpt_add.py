"""Add a breakpoint."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import get_address, get_int


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params, "ea", required=True)
    size = get_int(params, "size", default=0, minimum=0, maximum=64)
    bpt_type = get_int(params, "type", default=None, minimum=0, maximum=255)
    assert ea is not None and size is not None
    return ctx.dbg.bpt_add(ea, size, bpt_type)


METHOD = MethodSpec(
    name="dbg.bpt_add",
    group="dbg",
    summary="Add a software or hardware breakpoint at an address.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"]},
            "size": {"type": "integer", "minimum": 0, "maximum": 64, "default": 0},
            "type": {"type": "integer", "minimum": 0, "maximum": 255},
        },
        "required": ["ea"],
    },
    handler=handle,
)

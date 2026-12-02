"""Set or clear a breakpoint condition."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import get_address, get_str


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params, "ea", required=True)
    assert ea is not None
    condition = get_str(params, "condition", default=None, allow_empty=True) or None
    return ctx.dbg.bpt_condition(ea, condition)


METHOD = MethodSpec(
    name="dbg.bpt_cond",
    group="dbg",
    summary="Set or clear a breakpoint condition.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"]},
            "condition": {"type": ["string", "null"]},
        },
        "required": ["ea"],
    },
    handler=handle,
)

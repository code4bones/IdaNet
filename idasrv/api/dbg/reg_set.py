"""Write a debuggee register."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import MAX_U64, get_int, get_str, parse_int


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    name = get_str(params, "name", required=True)
    assert name is not None
    value = parse_int(params.get("value"), "value", minimum=-(1 << 63), maximum=MAX_U64)
    tid = get_int(params, "tid", default=None, minimum=0)
    return ctx.dbg.set_register(name, value, tid)


METHOD = MethodSpec(
    name="dbg.reg_set",
    group="dbg",
    summary="Set a register value on the current or a specified thread.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "name": {"type": "string"},
            "value": {"type": ["integer", "string"]},
            "tid": {"type": "integer", "minimum": 0},
        },
        "required": ["name", "value"],
    },
    handler=handle,
)

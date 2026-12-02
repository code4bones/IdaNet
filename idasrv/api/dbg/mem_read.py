"""Read debuggee memory."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import get_address, get_int


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params, "ea", required=True)
    size = get_int(params, "size", required=True, minimum=1, maximum=16 * 1024 * 1024)
    assert ea is not None and size is not None
    return ctx.dbg.read_memory(ea, size)


METHOD = MethodSpec(
    name="dbg.mem_read",
    group="dbg",
    summary="Read up to 16 MiB of debuggee memory and return base64 data.",
    kind="sync",
    params={
        "type": "object",
        "properties": {
            "ea": {"type": ["integer", "string"]},
            "size": {"type": "integer", "minimum": 1, "maximum": 16777216},
        },
        "required": ["ea", "size"],
    },
    handler=handle,
)

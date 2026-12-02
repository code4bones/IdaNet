"""Disable a breakpoint."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec
from idasrv.util import get_address


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    ea = get_address(params, "ea", required=True)
    assert ea is not None
    return ctx.dbg.bpt_disable(ea)


METHOD = MethodSpec(
    name="dbg.bpt_disable",
    group="dbg",
    summary="Disable a breakpoint at an address.",
    kind="sync",
    params={
        "type": "object",
        "properties": {"ea": {"type": ["integer", "string"]}},
        "required": ["ea"],
    },
    handler=handle,
)

"""Debugger status."""

from __future__ import annotations

from typing import Any

from idasrv.api.base import MethodSpec


def handle(ctx: Any, params: dict[str, Any]) -> dict[str, Any]:
    return ctx.dbg.status()


METHOD = MethodSpec(
    name="dbg.status",
    group="dbg",
    summary="Return debugger loaded state, process state, current thread and IP.",
    kind="sync",
    params={"type": "object", "properties": {}},
    handler=handle,
)
